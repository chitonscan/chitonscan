# ChitonScan release runbook

A release is two tags, in order: first the application, which publishes the images, then the Helm chart, which deploys them. Examples use 0.0.7; section 1 shows how to choose the number.

## 1. Before you start

You need:

- push access to `chitonscan/chitonscan` and `chitonscan/chitonscan-helm`, cloned side by side
- `git`, `gh`, `docker` with buildx, `helm` and `kubectl`

In the `chitonscan` clone, check that CI passed on the commit you will release and see what is in it:

```sh
git switch main && git pull --ff-only --tags
gh run list --workflow ci.yml --commit "$(git rev-parse HEAD)"
git log --oneline "$(git describe --tags --abbrev=0)"..HEAD
git diff --stat "$(git describe --tags --abbrev=0)"..HEAD -- internal/db/migrations api schemas
```

Stop if CI is not green. If the last command lists anything, the release has a migration or a contract change: describe it in the tag message.

### Find the current and next versions

The current version of each repository is its highest release tag on GitHub. The next version is the higher of the two with one added to the last number, used for both repositories. This reads the tags from GitHub, works from any directory and sets `V`:

```sh
latest() { git ls-remote --tags --refs "https://github.com/chitonscan/$1" 'v*' | sed 's|.*/||' | grep -v -e '-' | sort -V | tail -1; }
APP=$(latest chitonscan)
CHART=$(latest chitonscan-helm)
export V=$(printf '%s\n' "$APP" "$CHART" | sort -V | tail -1 | awk -F. '{sub(/^v/, "", $1); print $1 "." $2 "." $3 + 1}')
echo "application: $APP  chart: $CHART  next: $V"
```

Before this release it prints:

```
application: v0.0.6  chart: v0.0.6  next: 0.0.7
```

Use the same terminal for the rest of the release, because later commands use `V`.

If only the chart changed, skip section 2. In section 3, change only the chart's `version` and the README command, and leave `appVersion` and `ci/install/code-ref` as they are.

To see which version a cluster is running, look at the `CHART` and `APP VERSION` columns of `helm list -n chitonscan`.

To test images before a release, tag the application `v0.0.7-rc.1`, then `-rc.2` and so on. The final release drops the suffix.

To use a different number, set it yourself, without the `v`:

```sh
export V=0.0.7
```

## 2. Release the application

Pushing the tag publishes the `chitond`, `inspector` and `mirror` images to `ghcr.io/chitonscan`. The tag must be on `main`. A plain `vX.Y.Z` also moves `latest`; a pre-release such as `v0.0.7-rc.1` does not.

Write the tag message: the version, a blank line, then what operators need to know, including new migrations and prerequisites. For 0.0.7:

```sh
cat > /tmp/notes.txt <<EOF
v$V

chitond migrate now repairs invalid indexes left by an interrupted build,
on every run. Rebuilding a large index makes that upgrade take longer.

type_unknown is given only to unidentified files with high-entropy content.
Clean verdicts cached by earlier versions are not reused, so expect more
full scans just after the upgrade. No new migration.
EOF
```

Tag the commit you checked and push only the tag:

```sh
git tag -a "v$V" -F /tmp/notes.txt
deploy/version.sh   # must print exactly v0.0.7
git push origin "v$V"
```

Wait about 10 seconds for the run to appear, then watch it:

```sh
gh run watch --exit-status "$(gh run list --workflow release.yml --branch "v$V" --limit 1 --json databaseId --jq '.[0].databaseId')"
```

Check that each image has both `linux/amd64` and `linux/arm64`, and that `chitond` reports the version:

```sh
for i in chitond inspector mirror; do docker buildx imagetools inspect "ghcr.io/chitonscan/$i:v$V"; done
docker run --rm "ghcr.io/chitonscan/chitond:v$V" version
```

Do not start on the chart until all three images are there.

## 3. Release the chart

The chart has its own version and names the images it installs, so it needs a pull request before its tag. In the `chitonscan-helm` clone:

```sh
cd ../chitonscan-helm
git switch main && git pull --ff-only --tags
git switch -c "chore/release-$V"
sed -i "s/^version: .*/version: $V/; s/^appVersion: .*/appVersion: v$V/" charts/chitonscan/Chart.yaml
sed -i "s/--version [0-9][0-9.]* /--version $V /" README.md
git -C ../chitonscan rev-parse "v$V^{commit}" > ci/install/code-ref
git diff
```

The diff must change four lines in three files: `version` and `appVersion` in `Chart.yaml`, the install command in `README.md`, and the commit in `ci/install/code-ref`. On macOS, use `sed -i ''`.

Add any upgrade instructions to the README in the same pull request. For 0.0.7, say that the manual `scans_received` check is not needed when upgrading to this version, because `chitond migrate` repairs that index.

```sh
scripts/check.sh
git commit -am "chore(chart): release $V, which deploys application v$V"
git push -u origin HEAD
gh pr create --fill
gh pr checks --watch
```

The checks include real installs on amd64 and arm64, each allowed up to 60 minutes. When they pass, merge the pull request, then tag `main`:

```sh
gh pr merge --merge
git switch main && git pull --ff-only
grep -E '^(version|appVersion)' charts/chitonscan/Chart.yaml
git tag -a "v$V" -m "v$V"   # add upgrade warnings with a second -m
git push origin "v$V"
```

Watch the run, then check what was published:

```sh
gh run watch --exit-status "$(gh run list --workflow release.yml --branch "v$V" --limit 1 --json databaseId --jq '.[0].databaseId')"
helm show chart oci://ghcr.io/chitonscan/charts/chitonscan --version "$V"
```

The release is out when that prints the new `version` and `appVersion`. Neither workflow creates a GitHub Release.

## 4. Deploy

Commands assume the release and namespace are both `chitonscan`. Back up the database first: a rollback does not undo migrations. PostgreSQL must have `pg_trgm` available when upgrading from before 0.0.6.

List the invalid indexes in the database, so you know whether the migration has any to rebuild:

```sql
SELECT indexrelid::regclass FROM pg_index WHERE NOT indisvalid;
```

Then upgrade. Migrations run first, as a Job, and Helm waits only 5 minutes unless you give it longer:

```sh
helm upgrade chitonscan oci://ghcr.io/chitonscan/charts/chitonscan --version "$V" \
  --namespace chitonscan -f values.yaml --timeout 30m
```

Follow the migration from a second terminal once its pod is running. Helm deletes the Job when it succeeds, and its logs go with it:

```sh
kubectl -n chitonscan logs -f job/chitonscan-migrate -c migrate
```

Check the result:

```sh
for d in ingress web mirror worker; do kubectl -n chitonscan rollout status "deploy/chitonscan-$d" --timeout=10m; done
chitonscan --server https://your-scan-host --token-file token.txt README.md   # exit code 0 means clean
```

Skip `mirror` if you set `mirror.url`. Old worker pods finish their running scans before they stop, for up to about 24 hours by default, so some may stay in `Terminating`.

Run the SQL query again. From 0.0.7 it should return no rows for ChitonScan's indexes.

## 5. If something goes wrong

Never move or reuse a tag once anything has been published under it. Nodes keep the image they already pulled, so they would run different code under one version. Fix it on `main` and release the next patch.

| What happened | What to do |
| --- | --- |
| The tag check failed, so nothing was published | Delete the tag with `git push --delete origin "v$V"` and `git tag -d "v$V"`, fix the cause, then tag again |
| An image build failed for a passing reason, such as a network error | Run `gh run rerun <run-id> --failed` within a day. After that, rerun the whole workflow, because the build digests are kept for one day |
| An image build failed because of the code | Fix it on `main` and release the next patch |
| The chart push failed | Run `gh run rerun <run-id> --failed` |
| `helm upgrade` timed out | The migration is still running. Wait for it as shown below, then run `helm upgrade` again. Upgrading sooner deletes the Job and restarts any index build |
| The migration Job failed | Read its logs, fix the cause, then run `helm upgrade` again |
| The new version misbehaves | Roll back as shown below |

Wait for a migration that outlasted Helm:

```sh
kubectl -n chitonscan wait --for=condition=complete job/chitonscan-migrate --timeout=30m
```

Roll back to the previous revision:

```sh
helm -n chitonscan history chitonscan
helm -n chitonscan rollback chitonscan <revision> --wait --timeout 15m
```

A rollback restores the images and settings but leaves the database schema as it is. The application accepts a schema newer than it needs, as long as migrations only add to it. Check the tag messages before rolling back past a release that had a migration.

## Sources

- Application: [release workflow](https://github.com/chitonscan/chitonscan/blob/main/.github/workflows/release.yml)
- Chart: [release workflow](https://github.com/chitonscan/chitonscan-helm/blob/main/.github/workflows/release.yml) and [README](https://github.com/chitonscan/chitonscan-helm/blob/main/README.md)

