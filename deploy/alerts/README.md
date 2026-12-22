# Alert rules

`rules.yaml` is a plain Prometheus rules file: one group, `chitonscan`, with the alerts the service ships. Every metric in
it has the prefix `chitond_`; `api/metrics.txt` lists them with their labels. `rules_test.yaml` has the cases for
`promtool test rules`: each alert has one case where it fires, with its labels and annotations, and one where it does
not.

To use the rules with the Prometheus Operator, put the file's `groups` in the `spec` of a `PrometheusRule`. The chart
renders none.

To check them, with `promtool` of Prometheus 3.17 or later:

```sh
promtool check rules --lint=all --lint-fatal rules.yaml
promtool test rules rules_test.yaml
```

A Go test (`go test ./internal/obs`) fails if a rule or a case names a metric or a label that `api/metrics.txt` does not
have, or if an alert has no case.
