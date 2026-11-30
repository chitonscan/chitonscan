# Requirements and the tests that prove them

Each Must and Should requirement of the design (`docs/product/requirements.md`) against the tests in this repository that
prove it. `scripts/check.sh all` runs every test below, once with the fake engine and once against a real ClamAV; `BIG=1`
adds the size tests. A row marked **elsewhere** is proved by something this repository does not hold: the deployment
(chitonscan-helm), a cluster, or the load test, and says which.

| Requirement | Proved by |
|---|---|
| FR-1 webhook, test message, both spellings of the address | `frontdoor`: `TestReplies`, `TestWorkedExample`; `app`: `TestJobsConformToTheSchema` (the other spelling, both) |
| FR-2 401 and 400, counted, no scan | `frontdoor`: `TestAuthentication`, `TestRefusals` (counts `jobs_rejected_total`), `TestBodyLimit` |
| FR-3 callback once, 4 attempts on 5xx and errors, none on 4xx, the three bodies | `notify`: `TestDeliverySucceedsOn2xx`, `TestDeliveryRetries5xx`, `TestDeliveryRetriesTimeoutsAndRefusals`, `TestDeliveryStopsOn4xx`; `worker`: `TestCallbackOutcomes`, `TestJobFlow`; `pipeline`: `TestBodies`; `app`: `TestCallbacksAndResultsConformToTheSchemas` |
| FR-4 whole scan up to a limit, never above libclamav's | `config`: `TestWorkerRules` (rule 2); `pipeline`: `TestCleanWhole`, `TestCleanAndInfectedInStreamMode` |
| FR-5 inside archives clamd opens | `pipeline`: `TestEngineOpensAZip` (a deflated zip, real engine) |
| FR-6 chunks; overlap found and missed; a real 2.2 GiB file | `pipeline`: `TestChunkArithmetic`, `TestMarkerAcrossABoundary`; `server`: `TestChunkedFindsSignatureAcrossBoundary`, `TestChunkedOverlapTooSmallMissesIt`; `TestBigFileIsScannedInChunks` (`BIG=1`) |
| FR-7 say when content was not opened, by policy | `pipeline`: `TestChunkedCleanIsPlain` (note, warn, fail: no finding), `TestRarNotOpened`, `TestRarWithArchivesSkipIsPlain`, `TestNestedRarWithNoCommand`, `TestCacheHitRebuildsContentNotOpened`; `scanclient`: `TestContentNotOpenedLines` |
| FR-8 limit hits are not malware, with a policy | `pipeline`: `TestLimitPolicies`; `engine`: `TestLimit`; `server`: `TestLimitExceededIsNotMalware` |
| FR-9 large archives entry by entry; a 3 GiB tarball; budgets; encrypted rejected; 42.zip; nothing under an entry's name | `pipeline`: `TestEveryFormatIsOpened` (tar.zst, tar.xz, tar.gz, tar.bz2, 7z), `TestBareCompressedFile`, `TestDecoderMemoryIsALimit`, `TestEncrypted7zIsRejected`, `TestRarThroughTheOperatorsCommand`, `TestUnpackerOpensEveryFormat`, `TestUnpackerAndRar`, `TestArchive*`, `TestUnpack*`, `TestBomb42Encrypted`, `TestBomb42Unencrypted`, `TestBombOverlappingEntries`, `TestBombEncryptedInsideATar`, `TestBomb42Real` (`CHITOND_TEST_42ZIP`), `TestBigTarballIsExtractedAndScanned` (`BIG=1`); `worker`: `TestUnpackEndToEnd`, `TestUnpackerRestartScansOnlyWhatIsUnfinished` |
| FR-10 per-scanner options | `frontdoor`: `TestOptions`; `pipeline`: `TestArchiveSkipOption` |
| FR-11 202 quickly; 503 with a hint at the limit, counted | `frontdoor`: `TestReplies`, `TestRefusals`, `TestAdmitDurationIsObserved`; the admission latency itself is **elsewhere** (load test) |
| FR-12 direct scan API | `worker`: `TestAPIAuthentication`, `TestAPISyncScan`, `TestAPILargeArchiveIsInline`, `TestAPIRefusals`, `TestAPIAsync`, `TestAPILimits`, `TestAPIGroups`, `TestAPIMirrorUnavailable`; `queue`: `TestGetAPIKey`, `TestAccessRefusesOtherCommands`; `app`: `TestOpenAPIDirectScan` |
| FR-13 `chitonscan` | `scanclient`: `TestCleanAndInfected`, `TestExitCodes`, `TestDirectoriesAndSpecialFiles`, `TestStandardInput`, `TestBusyWorkerIsRetried`, `TestAsync`, `TestJSONAndQuietAndInfected`, `TestTokenHandling`; `app`: `TestChitonscanAgainstAWorker`; check.sh builds it for six platforms |
| FR-15 only the mirror reaches the CDN; a new pod is ready from the mirror alone | **elsewhere** (chitonscan-helm and a cluster); the worker's start-up wait for the engine is `worker`: `TestStart` |
| FR-16 signature version and age exposed; alerts | `worker`: `TestStatusAndHealth` (version, build time); `obs`: `TestEveryDocumentedMetricExists`; the alert rules and their tests are in chitonscan-helm |
| FR-17 scale on backlog; never kill a busy worker | the figures: `frontdoor`: `TestStatusQueue`, `TestIngressRequestRate` (ingress scaling), `app`: `TestOpenAPIBodies`; the scaling itself is **elsewhere** (chitonscan-helm, a cluster); a busy worker is not cut short: `worker`: `TestUnpackerFinishesDuringStop`, `TestShutdownWaitsForJobsToFinish` |
| FR-18 expiry, denied networks, allow-list | `frontdoor`: `TestAddresses`, `TestReplies`; `pipeline`: `TestDeniedAddress`; `netguard`: all four tests; `app`: `TestJobsConformToTheSchema` (expired, too long) |
| FR-19 drain on shutdown | `worker`: `TestShutdownYieldsRunningJobs`, `TestShutdownWaitsForJobsToFinish`, `TestReadinessAndDrain`, `TestDrainingUnpackerKeepsTakingBundles` |
| FR-20 multi-arch images; installable manifests | the image build: `scripts/check.sh all`, the release workflow (never run until a tag); the manifests are **elsewhere** (chitonscan-helm) |
| FR-22 durable at-least-once queue; redelivery; dead-letter | `queue`: `TestContractFullAccount`, `TestContractRestrictedAccount` (admit, take, leases, reaper, bury, lost pods, bundles), `TestNewProcessSeesQueuedJobs`, `TestAccessRefusesOtherCommands`; `worker`: `TestPoisonJobIsBuriedWithACallback`, `TestStoredResultIsDeliveredWithoutRescan`, `TestRecoveryRenewsHeldJobs`; `deploy/failure/run.py` (a harness that needs Docker and minutes) |
| FR-23 pull dispatch; refill within 200 ms | `worker`: `TestSlotsBoundConcurrency`, `TestSlotIsRefilledQuickly`; `queue`: contract `LanesWeighted`, `LanesIdleWake` |
| FR-24 verdict cache | `cache`: `TestContract`, `TestMemoryCeiling`, `TestBoundsAndBreaker`; `pipeline`: `TestCache*` (`TestCacheProfile`, `TestCacheOffForAJobWithoutUseCache`); `worker`: `TestVerdictStoredAfterReport`; `app`: `TestVerdictCacheServesTheSecondJob`, `TestVerdictCacheOff`, `TestVerdictCacheDownNeverFailsAJob` |
| FR-28 a consumer's share | `config`: `TestRule17ConsumerShare`; `queue`: contract `AdmitLimits`; `frontdoor`: `TestRefusals` (`consumer_full`) |
| FR-29 a stopping worker hands jobs back, up to a limit | `worker`: `TestShutdownYieldsRunningJobs`, `TestStopHandsBackAJobStillFetching`, `TestBundleOutlastingGraceIsTakenByAnotherWorker`; `queue`: contract `Yield`, `YieldExhausted` |
| NFR-1 scales horizontally | the state a worker shares is the queue and the mirror only (`queue` contract, `worker` tests with two workers); linear throughput is **elsewhere** (load test) |
| NFR-2 efficiency; pod ready in 3 minutes | a warm engine is reused (`worker`: `TestEndToEnd`); the start time is **elsewhere** (a cluster) |
| NFR-3 least privilege, bounded resources | the image is distroless, non-root, read-only (`Dockerfile`); the manifests' security context is checked in chitonscan-helm; caps: `config` rules, `pipeline` budget tests, `worker`: `TestAPILimits`, `queue`: `TestAccessRefusesOtherCommands` |
| NFR-4 health, metrics, one log line per job, alerts | `obs`: `TestHealthEndpoints`, `TestLogLineShape`, `TestMetricsAtZero`, `TestPublishedMetricNames`; `worker`: `TestJobFlow` (the job line), `TestStatusAndHealth`; the alert rules are tested in chitonscan-helm |
| NFR-5 no accepted job lost on a single failure | `queue` contract (lost pods, withdrawn fleet, results kept), `worker`: `TestUnpackerRestartScansOnlyWhatIsUnfinished`, `TestEngineUnreachableHandsTheJobBack`, `TestPoisonJobIsBuriedWithACallback`; two replicas and budgets are **elsewhere** |
| NFR-6 portability, amd64 and arm64 | the image is built for both by the release workflow; the tests run on arm64 (this machine's own runs); no cluster-specific names: `internal` holds none |
| NFR-7 performance baselines | **elsewhere** (`deploy/load/run.py`, recorded in `docs/load-baseline.md`); admission latency is observed by `frontdoor`: `TestAdmitDurationIsObserved` |
| NFR-8 every requirement has a test; deterministic | this file; no test needs an unmocked outside service (the fake engine, a throwaway Valkey and `httptest` servers) |
| NFR-9 ClamAV 1.x; wire-format conformance | `schemas`: `TestSchemas`, `TestSchemasAreTheDesigns`; `app`: `TestJobsConformToTheSchema`, `TestCallbacksAndResultsConformToTheSchemas`; every `pipeline` result body and every direct scan result is validated against the design's schemas; the real-engine pass runs the suite on the ClamAV image of `scripts/check.sh` |
| NFR-10 environment configuration, validated at start, documented | `config`: `TestWorkerRules` (every rule, failing and passing), `TestRule*`, `TestBadValues`, `TestEverySettingIsDocumented` |
| NFR-11 Apache-2.0, ClamAV at arm's length | `LICENSE`; ClamAV is a separate process reached over a socket (`engine`, `clamd`) |
| NFR-12 no credentials in logs | `obs`: `TestLogNeverContainsCredentials`; `frontdoor`: `TestNoCredentialsInLogsOrReplies`; `seal`: `TestCredentialsDoNotPrint`, `TestErrorsNeverQuoteAKey`; `worker`: `noLeaks` in the job tests; `TestAPISyncScan` (the token) |
| NFR-13 throughput and latency | **elsewhere** (load test) |
| NFR-14 OpenAPI | `app`: `TestOpenAPIRoutes`, `TestOpenAPIWebhookResponses`, `TestOpenAPIBodies`, `TestOpenAPIDirectScan`; the document is validated by check.sh |

Could requirements built: FR-26 lanes (`queue`: `LanesWeighted`, `LanesIdleWake`; `app`: `TestLanesAreServedByWeight`) and FR-27 heavy slots (`worker`:
`TestHeavy*`), FR-21 is not built, FR-14 `chitonctl` is not built. FR-31 is in part: a webhook job's groups and user are checked against
its consumer's entry (`config`: `TestConsumerLabels`; `frontdoor`: `TestGroupAndUserOptions`, `TestLabels`); the scan records and the
dashboard are not built.
