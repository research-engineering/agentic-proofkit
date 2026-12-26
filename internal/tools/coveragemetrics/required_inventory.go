package main

type inventoryKey struct {
	requirementID string
	scenarioID    string
}

type requiredInventoryEntry struct {
	commandIDs         []string
	environmentClasses []string
	selectors          []string
	witnessPath        string
}

func requiredBindingWitnessInventory() map[inventoryKey]requiredInventoryEntry {
	return map[inventoryKey]requiredInventoryEntry{
		{"REQ-PROOFKIT-RETIRE-001", "proofkit.consumer-infra-retirement.migration-plan-retirement-gates"}: {
			witnessPath: "internal/command/migrationplan/migrationplan_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBlockerReasonSlugKeepsEveryReasonCharacter", "TestBuildGroupsParityBlockersByOwnerAndReasonWithoutLosingEvidence"},
		},
		{"REQ-PROOFKIT-RETIRE-001", "proofkit.consumer-infra-retirement.migration-plan-blocker-coverage"}: {
			witnessPath: "internal/command/migrationplan/structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestOutputStructureCoversReadyAndBlockedPlans"},
		},
		{"REQ-PROOFKIT-RETIRE-001", "proofkit.consumer-infra-retirement.migration-plan-cli-retirement-gates"}: {
			witnessPath: "scripts/profile-registry-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-RETIRE-002", "proofkit.consumer-infra-retirement.package-runtime-dependency-admission"}: {
			witnessPath: "internal/command/packageruntimedependency/package_runtime_dependency_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBuildAdmitsExternalRuntimeDependencyAndRejectsWorkspaceResolution", "TestBuildRejectsLockfileIntegrityDrift", "TestBuildRejectsNonSemVerPackageVersions"},
		},
		{"REQ-PROOFKIT-RETIRE-003", "proofkit.consumer-infra-retirement.workspace-registry-admission"}: {
			witnessPath: "internal/command/workspaceregistry/workspaceregistry_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestAdmittedRootScriptNamesAbsenceIsNotAnEmptyAllowlist", "TestBuildAdmitsWorkspaceRegistryAndRejectsMissingScriptTarget", "TestDeclaredScriptOptionForms", "TestRootOnlyWorkspace"},
		},
		{"REQ-PROOFKIT-RETIRE-003", "proofkit.consumer-infra-retirement.workspace-registry-policy-statuses"}: {
			witnessPath: "internal/command/workspaceregistry/structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestOutputStructureCoversPassedFailedAndSkippedRules"},
		},
		{"REQ-PROOFKIT-RETIRE-003", "proofkit.consumer-infra-retirement.workspace-registry-cli-policies"}: {
			witnessPath: "scripts/profile-registry-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-RETIRE-004", "proofkit.consumer-infra-retirement.repo-profile-admission"}: {
			witnessPath: "internal/command/repoprofileadmission/repo_profile_admission_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBuildAdmitsValidRepoProfileAndRejectsRootPackageMismatch", "TestBuildRejectsExternalNetworkWithoutEnvironmentClassPolicy", "TestProfilePathJoinsUseExactNames"},
		},
		{"REQ-PROOFKIT-SPEC-010", "proofkit.spec-proof-core.requirement-impact-input-compose"}: {
			witnessPath: "internal/command/requirementimpactinput/requirementimpactinput_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBuildComposesInputAndRoutesChangedBlockingRequirement", "TestImpactCompositionPreservesExactPathIdentity", "TestUncoveredGeneratedPathsSurviveImpactAdmission"},
		},
		{"REQ-PROOFKIT-SPEC-023", "proofkit.spec-proof-core.requirement-traceability-evidence-planes"}: {
			witnessPath: "internal/command/requirementgraph/requirementgraph_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBuildKeepsTraceabilityEvidencePlanesDistinct", "TestGraphRangeUsesExactSourcePath", "TestGraphReadmissionUsesTypedPaths"},
		},
		{"REQ-PROOFKIT-SPEC-006", "proofkit.spec-proof-core.coverage-input-compose"}: {
			witnessPath: "internal/command/requirementcoverageinput/requirementcoverageinput_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBuildComposesInputPreservesDeclaredUniverseAndAllowsDownstreamFailures", "TestComposeRetainsDeclaredTestSurfaceIdentity"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.repository-transaction.current-state-locked-replay"}: {
			witnessPath: "internal/kernel/repositorytransaction/replay_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestApplyRequiresReceiptForPreviouslyChangedTargets", "TestReplayAppliedRequiresCurrentNativePlanAndExactRetainedResult"},
		},
		{"REQ-PROOFKIT-PACKAGE-002", "proofkit.package-boundary.readiness-policy-section-scope"}: {
			witnessPath: "internal/command/readinesscloseout/policy_table_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestReadinessSectionScopeFollowsHeadingTree"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.rollback-created-directory-ownership"}: {
			witnessPath: "internal/kernel/repositorytransaction/directory_cleanup_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestApplyRejectsUnreachedDirectoriesBeforePublication", "TestPreparingRollbackPreservesUnrecordedDirectories", "TestRecoveryClosesOneUnacknowledgedDirectory", "TestRecoveryRejectsUnreachedDirectoriesBeforeDirection"},
		},
		{"REQ-PROOFKIT-SPEC-003", "proofkit.spec-proof-core.self-hosting-witness-command-identity"}: {
			witnessPath: "internal/command/requirementbinding/projections_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestProofSliceSelectsExactPaths", "TestSelfHostingProofSliceSelectsActualWitnesses", "TestSelfHostingWitnessCommandIdentityMatchesWitnessPlan"},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.release-replay-attempt-isolation"}: {
			witnessPath: "internal/tools/releasemanifest/archive_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestArchiveReplayPreservesOriginalAndRecordsFreshAttempt", "TestArchiveReplayRejectsMetadataDriftBeforeOutput", "TestArchiveReplayRejectsNewPublicationForEachRegistry"},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.pypi-registry-manifest-input"}: {
			witnessPath: "internal/tools/pypiregistry/output_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCaptureAndReadRejectContradictoryWheelIdentity", "TestCaptureRequiresWheelURLBeforeManifestAdmission", "TestRunConfinesRegistryOutput"},
		},
		{"REQ-PROOFKIT-QUALITY-012", "proofkit.supply-chain-quality.tarball-pilot-authority"}: {
			witnessPath: "internal/command/releaseauthority/releaseauthority_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestTarballPilotSeparatesManifestFromRegistryAuthority"},
		},
		{"REQ-PROOFKIT-PACKAGE-006", "proofkit.package-boundary.wheel-manifest-binary-version"}: {
			witnessPath: "internal/tools/pythonpackage/output_boundary_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestPythonBuilderRejectsManifestVersionDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-011", "proofkit.supply-chain-quality.required-unicode-step-environment"}: {
			witnessPath: "scripts/workflow_legacy_unicode_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCILegacyUnicodeRequiresPositiveMode"},
		},
		{"REQ-PROOFKIT-QUALITY-015", "proofkit.supply-chain-quality.coverage-inventory-reconciliation"}: {
			witnessPath: "internal/tools/releasecloseoutinput/self_evidence_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestSelfEvidenceBindsCoverageToCurrentInventories"},
		},
		{"REQ-PROOFKIT-QUALITY-015", "proofkit.supply-chain-quality.observed-execution-exit"}: {
			witnessPath: "internal/tools/releasecloseoutinput/self_evidence_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestSelfEvidenceRequiresObservedExecutionExit"},
		},
		{"REQ-PROOFKIT-QUALITY-015", "proofkit.supply-chain-quality.receipt-artifact-and-provenance-identity"}: {
			witnessPath: "internal/tools/releasecloseoutinput/self_evidence_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestSelfEvidenceBindsProducerAndRunToProvenance", "TestSelfEvidenceRejectsCorrelatedArtifactReferenceDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-015", "proofkit.supply-chain-quality.release-channel-cardinality"}: {
			witnessPath: "internal/tools/releasecloseoutinput/main_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCloseoutRequiresExactlyOneRowPerManifestChannel"},
		},
		{"REQ-PROOFKIT-RECEIPT-004", "proofkit.receipt-authority.bundle-command-and-provenance-linkage"}: {
			witnessPath: "internal/command/specproofbundleadmission/linkage_relation_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBundleRetainsDeclaredEnvironmentsPerCommand", "TestBundleSelectorUnionsRequirementAndScenarioCommands", "TestMergeReceiptLinksExactProvenancePath"},
		},
		{"REQ-PROOFKIT-SPEC-003", "proofkit.spec-proof-core.parallel-selector-path-identity"}: {
			witnessPath: "internal/command/witnessschedulerplan/parallel_conflicts_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestParallelSelectorsUseCanonicalRepositoryPaths", "TestSchedulerPathIdentityChangesNodeDigest"},
		},
		{"REQ-PROOFKIT-SPEC-004", "proofkit.spec-proof-core.impact-binding-and-source-completeness"}: {
			witnessPath: "internal/command/impact/impact_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBuildRequiresEveryBindingAtEachChangedWitnessPath", "TestGeneratedMirrorNeedsIndependentChangeEvenWithOverlappingPattern", "TestImpactFailurePathDomainIsLimitedToUncoveredOutputs"},
		},
		{"REQ-PROOFKIT-SPEC-004", "proofkit.spec-proof-core.selective-command-receipt-path-identity"}: {
			witnessPath: "internal/command/selectivegateevidence/path_admission_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCommandSourcePathBindsTheExactReceiptAndDecision"},
		},
		{"REQ-PROOFKIT-SPEC-006", "proofkit.spec-proof-core.falsifier-supersession-order"}: {
			witnessPath: "internal/command/testevidenceinventory/testevidenceinventory_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestInventoryRejectsSelfSupersessionWithAnIndependentActiveFalsifier", "TestSupersessionOrdersOnThreeEquivalentFalsifiers"},
		},
		{"REQ-PROOFKIT-WORKFLOW-011", "proofkit.agent-workflow.workflow-color-format-relation"}: {
			witnessPath: "internal/app/agent_workflow_command_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestWorkflowColorRequiresExplicitText"},
		},
		{"REQ-PROOFKIT-WORKFLOW-015", "proofkit.agent-workflow.project-status-closed-stdout"}: {
			witnessPath: "internal/app/project_status_command_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestProjectStatusClosedStdoutReturnsFailure"},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-hand-authored"}: {
			witnessPath: "internal/command/requirementsourceconversion/conversion_test.go",
			selectors: []string{
				"TestConversionMatchesHandAuthoredDocuments",
				"TestExportIsIndependentOfCallerOrder",
				"TestFlatDocumentAloneReconstructsTheCompleteModel",
				"TestFlatFieldInventoryMatchesTheModel",
				"TestIdenticalValuesKeepTheirDistinctOwners",
				"TestResolvedFieldsRequireTheExclusiveTotalPartition",
				"TestRoundTripsAreIdempotent",
				"TestSelfHostedSourcesRoundTrip",
			},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-edits"}: {
			witnessPath: "internal/command/requirementsourceconversion/edit_test.go",
			selectors: []string{
				"TestImportAppliesValueEditsUnderBaselineOwnership",
				"TestImportRefusesOwnershipChangesAndDisagreements",
				"TestReorderedBaselineIsNotStale",
			},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-refusal"}: {
			witnessPath: "internal/command/requirementsourceconversion/refusal_test.go",
			selectors: []string{
				"TestFlatCoordinateRefusals",
				"TestFlatStructureRefusals",
				"TestFormatIdentityRefusals",
				"TestModelRefusalsUseFlatCoordinates",
				"TestRefusalsAreBoundedAndDeterministic",
			},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-structure"}: {
			witnessPath: "internal/command/requirementsourceconversion/structure_test.go",
			selectors: []string{
				"TestEmissionsConformToPublishedStructures",
				"TestPublishedStructuresReuseTheirOwners",
			},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-contract"}: {
			witnessPath: "internal/tools/commandcontractgen/source_conversion_structure_test.go",
			selectors: []string{
				"TestSourceConversionVariantsCoverTheClosedTargetVocabulary",
			},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-cli"}: {
			witnessPath: "internal/app/requirement_source_conversion_command_test.go",
			selectors: []string{
				"TestRequirementSourceConversionCLI",
				"TestRequirementSourceConversionOutputBound",
				"TestRequirementSourceConversionOutputPublication",
				"TestRequirementSourceConversionOutputRefusesProtectedNamespaces",
			},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-version-edge"}: {
			witnessPath: "internal/app/source_conversion_version_edge_test.go",
			selectors: []string{
				"TestSourceConversionVersionEdgeRejectsUndeclaredInventory",
				"TestSourceConversionVersionEdgeRequiresBothDefinitions",
			},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-installed-carrier"}: {
			commandIDs:         []string{"proofkit.go-test", "proofkit.package-artifact"},
			environmentClasses: []string{"local-go", "local-go-python"},
			witnessPath:        "internal/tools/workflowsmoke/workflow_smoke_test.go",
			selectors: []string{
				"TestVerifyAcceptsApplicationCLI",
				"TestVerifyRejectsCarrierContractMutations",
			},
		},
		{"REQ-PROOFKIT-SPEC-044", "proofkit.spec-proof-core.source-conversion-schema-independent-runtime"}: {
			commandIDs:         []string{"proofkit.boundary-contract-check"},
			environmentClasses: []string{"local-go-node"},
			witnessPath:        "scripts/source-conversion-structure.test.mjs",
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.integration-schema-independent-runtime"}: {
			witnessPath: "scripts/integration-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.integration-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/integration_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestIntegrationStructuresBindFiveOutputDirections"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.materialization-schema-independent-runtime"}: {
			witnessPath: "scripts/materialization-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.materialization-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/materialization_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestAdoptionStructuresBindSevenDirectionsAndRetainIdentities"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.proof-lookup-schema-independent-runtime"}: {
			witnessPath: "scripts/proof-lookup-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.proof-lookup-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/proof_lookup_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestProofLookupStructuresPreserveVersionsAndOwnerIsolation"},
		},
		{"REQ-PROOFKIT-QUALITY-002", "proofkit.supply-chain-quality.release-sbom-build-info-admission"}: {
			witnessPath: "internal/tools/releasesbom/main_test.go",
			commandIDs:  []string{"proofkit.go-test", "proofkit.release-sbom"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestAdmitReleaseFileRejectsUnreadableRequiredBinary", "TestBinaryRuntimeModulesRejectsUnreadableBuildInfo", "TestDependencyFreeGoBinaryBuildInfo", "TestReleaseFileEvidenceAllowsNonbinaryWithoutBuildInfo"},
		},
		{"REQ-PROOFKIT-QUALITY-002", "proofkit.supply-chain-quality.release-sbom-build-info-framing"}: {
			witnessPath: "internal/tools/releasesbom/buildinfo_test.go",
			commandIDs:  []string{"proofkit.go-test", "proofkit.release-sbom"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBinaryBuildInfoRejectsSilentMetadataLoss", "TestBinaryBuildInfoReleaseTargetMatrix"},
		},
		{"REQ-PROOFKIT-QUALITY-002", "proofkit.supply-chain-quality.release-sbom-artifact-subject-admission"}: {
			witnessPath: "internal/tools/releasemanifest/sbom_subjects_test.go",
			commandIDs:  []string{"proofkit.go-test", "proofkit.package-artifact"}, environmentClasses: []string{"local-go", "local-go-python"},
			selectors: []string{"TestReleaseManifestRequiresExactSBOMFileSubjects"},
		},
		{"REQ-PROOFKIT-QUALITY-002", "proofkit.supply-chain-quality.release-sbom-closeout-subject-admission"}: {
			witnessPath: "internal/tools/releasecloseoutinput/main_test.go",
			commandIDs:  []string{"proofkit.go-test", "proofkit.package-gate"}, environmentClasses: []string{"local-go", "local-go-python"},
			selectors: []string{"TestBuildInputFailsClosedForEachBlockingEvidenceClass", "TestBuildInputProducesAdmittedSatisfiedCloseout"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.impact-schema-independent-runtime"}: {
			witnessPath: "scripts/impact-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.selective-proof-schema-independent-runtime"}: {
			witnessPath: "scripts/selective-proof-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.proof-routing-schema-independent-runtime"}: {
			witnessPath: "scripts/proof-routing-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.proof-routing-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/proof_routing_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestOptionalInputVersionPreservesRequiredFieldPartition", "TestProofRoutingStructuresBindOwnersAndRejectRehashedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.public-api-schema-independent-runtime"}: {
			witnessPath: "scripts/public-api-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.public-api-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/public_api_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestOutOfBandConsumerIdentityRejectsMetadataDrift", "TestOutOfBandContractVersionDoesNotInventWireFields", "TestPublicAPIStructuresRejectRehashedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.workspace-schema-independent-runtime"}: {
			witnessPath: "scripts/workspace-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.workspace-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/workspace_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestWorkspaceStructuresBindExactOwnersAndRejectRehashedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.report-admission-schema-independent-runtime"}: {
			witnessPath: "scripts/report-admission-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.boundary-cli-contract"}: {
			witnessPath: "internal/app/boundary_contract_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBoundaryCLIHistoricalWireAndTransports"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.boundary-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/boundary_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBoundaryNativeStructuresAreDetached", "TestBoundaryNativeStructuresRejectRehashedNestedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.boundary-schema-independent-runtime"}: {
			witnessPath: "scripts/boundary-structure.test.mjs",
			commandIDs:  []string{"proofkit.boundary-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.graph-native-vocabulary"}: {
			witnessPath: "internal/command/requirementgraph/output_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestGraphKindVocabularyPreservesNativeAdmission", "TestGraphOutputStructureIsDetached"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.graph-cli-contract"}: {
			witnessPath: "internal/app/graph_output_contract_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestGraphCLIHistoricalCarriersAndExactIntegerTransports", "TestGraphOutputContractMatchesNativeOwner", "TestGraphSchemaWitnessPlanClosure"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.graph-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/graph_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestGraphOutputStructureRejectsRehashedNestedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.graph-schema-independent-runtime"}: {
			witnessPath: "scripts/graph-structure.test.mjs",
			commandIDs:  []string{"proofkit.graph-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.spec-tree-cli-contract"}: {
			witnessPath: "internal/app/spec_tree_contract_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestSpecTreeCLIExactDisplayOrderTokens", "TestSpecTreeCLIHistoricalWireAndTransports", "TestSpecTreeOutputContractsMatchNativeOwners"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.spec-tree-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/spec_tree_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestSpecTreeOutputStructuresRejectRehashedNestedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.spec-tree-schema-isolation"}: {
			witnessPath: "internal/command/requirementspectree/output_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestSpecTreeOutputStructuresAreDetached"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.spec-tree-schema-independent-runtime"}: {
			witnessPath: "scripts/spec-tree-structure.test.mjs",
			commandIDs:  []string{"proofkit.spec-tree-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.compact-schema-package-references"}: {
			witnessPath: "internal/tools/packageverify/reference_inventory_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestPublishedContractReferenceInventoryAcceptsCurrentNativeSchema", "TestSchemaDefinitionsAndReferencesAreResourceBound", "TestSchemaPropertyNamesAreNotPackageReferences", "TestSchemaReferenceInventoryCannotHideRealReferences"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.compact-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/compact_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCompactChildBindingsHaveExactIndependentConsumers", "TestCompactStructureVersionAndRehashedClausesRemainOwnerBound"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.compact-schema-isolation"}: {
			witnessPath: "internal/kernel/compactproofcontract/structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCompactInputStructureIsDetachedAndPreservesNativeAdmission"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.compact-contract-resource-bounds"}: {
			witnessPath: "internal/tools/pythonpackage/contract_resource_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestWheelContractResourceLimitDoesNotRaiseOtherEntryLimits"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.compact-schema-independent-runtime"}: {
			witnessPath: "scripts/compact-proof-structure.test.mjs",
			commandIDs:  []string{"proofkit.compact-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.receipt-cli-contract"}: {
			witnessPath: "internal/app/receipt_contract_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestReceiptCLIHistoricalWireAndTransports", "TestReceiptTrustCLIExactIntegerTokens"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.proof-receipt-schema-isolation"}: {
			witnessPath: "internal/command/proofreceiptadmission/admission_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestReceiptAdmissionStructuresAreDetachedFromNativePolicy"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.producer-receipt-schema-isolation"}: {
			witnessPath: "internal/command/receiptproduceradmission/admission_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestReceiptAdmissionStructuresAreDetachedFromNativePolicy"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.receipt-admission-schema-independent-runtime"}: {
			witnessPath: "scripts/receipt-admission-structure.test.mjs",
			commandIDs:  []string{"proofkit.receipt-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.receipt-admission-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/receipt_admission_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestReceiptNativeStructuresRejectRehashedNestedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.receipt-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/receipt_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestReceiptChildBindingsPreserveOwnersInStructuredParent", "TestReceiptStructuresRejectRehashedNestedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.receipt-shared-structures"}: {
			witnessPath: "internal/kernel/jsonshape/inventory_projection_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBoundedStringGrammarPreservesCodePointLimits", "TestRequiredObjectPreservesItsExactInventory", "TestTrimSpacePatternClassMatchesNativeWhitespace"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.receipt-report-carriers"}: {
			witnessPath: "internal/kernel/report/structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestNestedStructuresOwnJSONValueCarriers"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.receipt-schema-independent-runtime"}: {
			witnessPath: "scripts/receipt-structure.test.mjs",
			commandIDs:  []string{"proofkit.receipt-contract-check"}, environmentClasses: []string{"local-go-node"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.branch-native-contract"}: {
			witnessPath: "internal/command/branchauthority/structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBranchIdentifiersAndNormalizedCollisions", "TestBranchRequiredMembersAndUnknownFieldsFailAtAdmission", "TestBranchStructuresAreDetachedFromEachOtherAndNativePolicy", "TestBranchStructuresDeclareExactNestedCarriers", "TestBranchWireEvaluationTruthTableAndOrder"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.branch-cli-contract"}: {
			witnessPath: "internal/app/branch_contract_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBranchAuthorityCLISeparatesFramingAdmissionAndEvaluation", "TestBranchAuthorityCLIWireAndInputTransports"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.branch-schema-owner"}: {
			witnessPath: "internal/tools/commandcontractgen/native_structures_test.go",
			commandIDs:  []string{"proofkit.command-contract-check", "proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestBranchNativeStructuresRejectRehashedNestedDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-014", "proofkit.supply-chain-quality.external-release-authority-typed-projection"}: {
			witnessPath: "internal/command/externalconsumer/externalconsumer_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestAdmittedReleaseAuthorityIgnoresMutableJSON", "TestBuildRejectsRegistryReleaseAuthorityProjection", "TestBuildUsesAdmittedReleaseAuthorityProjection", "TestConsumerRequiresPrettyAuthorityDigest", "TestExpectedReleaseAuthorityOutputUsesOwnerDigest", "TestExternalConsumerAdmitsProjectManifestPilot"},
		},
		{"REQ-PROOFKIT-SPEC-020", "proofkit.spec-proof-core.requirement-context-numeric-contract"}: {
			witnessPath: "internal/command/requirementcontext/slice_input_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestSliceLimitSchemaDefaultsAndBounds", "TestSliceNativeLimitDiagnosticsAndPrecedence", "TestSliceNumericStructureMatchesNativeLimits"},
		},
		{"REQ-PROOFKIT-SPEC-020", "proofkit.spec-proof-core.requirement-context-integer-domain"}: {
			witnessPath: "internal/kernel/jsonshape/integer_range_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestIntegerRangeDefaultsAreDetachedAnnotations", "TestIntegerRangePreservesTokenDomainAndBoundaries"},
		},
		{"REQ-PROOFKIT-SPEC-022", "proofkit.spec-proof-core.requirement-semantic-diff-numeric-contract"}: {
			witnessPath: "internal/command/requirementdiff/input_structure_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestDiffNativeLimitDiagnosticsAndPrecedence", "TestDiffNumericStructureMatchesWholeOperation"},
		},
		{"REQ-PROOFKIT-SPEC-022", "proofkit.spec-proof-core.requirement-semantic-diff-scenario-entries"}: {
			witnessPath: "internal/command/requirementdiff/scenario_changes_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{
				"TestBuildReportsScenarioLevelChanges",
				"TestBuildRepresentsChangesBetweenEmptyAndNonEmptyArrays",
				"TestScenarioComparisonFieldsCoverEveryScenarioField",
				"TestScopedScenarioIdentityRoundTripsThroughOutputAdmission",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-canonical-contract-identity"}: {
			witnessPath: "internal/app/canonical_path_contract_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCanonicalPathContractIdentitySeparatesWireVersion"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-canonical-caseless"}: {
			witnessPath: "internal/kernel/repositorytransaction/canonical_recovery_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCanonicalDialectFreshMergeSplitAndRecovery", "TestCanonicalDialectFreshReplayRejectsLegacyReceipt", "TestCanonicalDialectPreservesFrozenV1V2Bytes", "TestCanonicalDialectVersionForgeriesAndNativeAuthority", "TestCanonicalDialectWholeLegacyASCIILifecycle", "TestCanonicalDialectWholeLegacyRecovery"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-required-unicode-positive"}: {
			witnessPath: "internal/kernel/repositorytransaction/canonical_recovery_test.go",
			commandIDs:  []string{"proofkit.transaction-legacy-positive"}, environmentClasses: []string{"local-go-legacy-positive"},
			selectors: []string{"TestCanonicalDialectWholeLegacyRecovery"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-native-fixture-admission"}: {
			witnessPath: "internal/kernel/repositorytransaction/canonical_fixture_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCanonicalFixtureExclusivePreparationAndVector", "TestCanonicalFixtureModeAndEvidencePredicates", "TestCanonicalFixtureRejectsASCIISubstitution", "TestCanonicalFixtureVectorRejectsIndependentMutants"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-unmanaged-split-refusal"}: {
			witnessPath: "internal/kernel/repositorytransaction/canonical_refusal_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCanonicalDialectUnmanagedSplitRoutesRejectBeforeEffects"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-positive-ci-closure"}: {
			witnessPath: "scripts/workflow_legacy_unicode_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCILegacyUnicodeRequiresPositiveMode", "TestLegacyUnicodeWitnessPlanClosure"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-path-unicode17"}: {
			witnessPath: "internal/kernel/pathidentity/canonical_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCanonicalCaseFoldCherokeeIsStableAndLegacyIsFrozen", "TestCanonicalCaselessExactKeysAndDialectClasses", "TestCanonicalCaselessPathBoundsAndPrefixes", "TestCanonicalCaselessUnicode17Corpus", "TestCanonicalFoldPinnedUnicode17Tables"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-canonical-observation"}: {
			witnessPath: "internal/kernel/repositorytransaction/canonical_observation_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCanonicalControlObservationVersionNamesAndOrder"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-exact-route-dialect"}: {
			witnessPath: "internal/kernel/rootpath/dialect_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestExactEntryUsesOneAdmittedDialect"},
		},
		{"REQ-PROOFKIT-SPEC-043", "proofkit.spec-proof-core.transaction-signal-scope"}: {
			witnessPath: "internal/app/transaction_signal_test.go",
			selectors:   []string{"TestTransactionSignalScopeCloseJoins"},
		},
		{"REQ-PROOFKIT-SPEC-043", "proofkit.spec-proof-core.transaction-signal-native"}: {
			witnessPath: "internal/app/transaction_signal_process_unix_test.go",
			selectors: []string{
				"TestTransactionSignalScopeFirstSignalRestores",
				"TestTransactionSignalScopeNoSignal",
				"TestTransactionSignalScopeSecondSignal",
			},
		},
		{"REQ-PROOFKIT-SPEC-043", "proofkit.spec-proof-core.transaction-signal-command-boundary"}: {
			witnessPath: "internal/app/transaction_signal_command_unix_test.go",
			selectors: []string{
				"TestTransactionSignalCommandBoundary",
				"TestTransactionSignalDefaultStdinInterruption",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-residue-cli"}: {
			witnessPath: "internal/app/transaction_residue_command_test.go",
			selectors: []string{
				"TestTransactionInspectResidueCLI",
				"TestTransactionQuarantineResidueCLI",
				"TestTransactionResidueInvocationAndPresentation",
				"TestTransactionResidueLostOutputAcknowledgment",
				"TestTransactionResidueStructuralContracts",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-residue-projection"}: {
			witnessPath: "internal/command/transactionresidue/residue_test.go",
			selectors: []string{
				"TestResidueOutputStructuresRejectIndependentMutants",
				"TestResidueProjectionUsesNativeObservation",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-residue-disposition"}: {
			witnessPath: "internal/kernel/repositorytransaction/residue_test.go",
			selectors: []string{
				"TestPreparationResidueAdmitsTokenBeforeIO",
				"TestPreparationResidueDestinationFirstLostAcknowledgment",
				"TestPreparationResidueDestinationRoutes",
				"TestPreparationResidueDeterministicReobservationBarriers",
				"TestPreparationResidueFilesystemOperands",
				"TestPreparationResidueLockModesAndBusy",
				"TestPreparationResidueMissingNamespaceAndSourceStayReadOnly",
				"TestPreparationResidueNumericOwnershipOperand",
				"TestPreparationResidueOperationalErrorsNeverEligibility",
				"TestPreparationResiduePostPublicationFailures",
				"TestPreparationResiduePreservesWholeDirectoryAndTerminal",
				"TestPreparationResidueRejectsForbiddenShapes",
				"TestPreparationResidueRejectsRecognizedPlans",
				"TestPreparationResidueStaleTokenOperands",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-residue-observation"}: {
			witnessPath: "internal/kernel/repositorytransaction/residue_observation_test.go",
			selectors: []string{
				"TestPreparationResidueCleanTerminalOwnerParity",
				"TestPreparationResidueExactTokenReference",
				"TestPreparationResiduePinsParentThroughFinalReadback",
				"TestPreparationResidueStableReadRejectsIntervalChanges",
				"TestPreparationResidueTerminalReadFailureAndCancellation",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-residue-native-filesystem"}: {
			witnessPath: "internal/kernel/repositorytransaction/residue_unix_test.go",
			selectors: []string{
				"TestPreparationResidueRejectsForeignOwnerOperand",
				"TestPreparationResidueRejectsSpecialFileWithoutBlocking",
			},
		},
		{"REQ-PROOFKIT-QUALITY-027", "proofkit.supply-chain-quality.unsupported-key-diagnostic-count"}: {
			witnessPath: "internal/kernel/admit/fields_test.go",
			selectors: []string{
				"TestKnownKeysDiagnosticsDependOnlyOnContextAndCount",
				"TestKnownKeysPreservesExactAdmissionAndInput",
				"TestKnownKeysRedactsSecretLikeUnsupportedFieldNames",
			},
		},
		{"REQ-PROOFKIT-QUALITY-027", "proofkit.supply-chain-quality.unsupported-key-diagnostic-cli"}: {
			witnessPath: "internal/app/unsupported_key_diagnostics_cli_test.go",
			selectors:   []string{"TestKnownKeysNativeCLIDiagnostics"},
		},
		{"REQ-PROOFKIT-QUALITY-027", "proofkit.supply-chain-quality.generator-flag-diagnostics"}: {
			witnessPath: "scripts/generator_flags_test.go",
			selectors:   []string{"TestGeneratorFlagDiagnosticsPreserveProcessContract"},
		},
		{"REQ-PROOFKIT-QUALITY-027", "proofkit.supply-chain-quality.flag-diagnostic-adapter"}: {
			witnessPath: "internal/kernel/diagnostic/flags_test.go",
			selectors: []string{
				"TestParseFlagsCapturesSplitUsageAndBoundsOutput",
				"TestParseFlagsPreservesStandardParserObservations",
				"TestParseFlagsRedactsWholeDiagnostics",
				"TestParseFlagsRejectsNonReturningHandlersBeforeParsing",
			},
		},
		{"REQ-PROOFKIT-SPEC-039", "proofkit.spec-proof-core.graph-reference-window"}: {
			witnessPath: "internal/command/requirementbrowser/workspace_graph_test.go",
			selectors: []string{
				"TestGraphLayoutFixtureAdmitsExactNativeRelations",
				"TestGraphWindowDistinguishesOffPageParentsWithoutInferringEdges",
				"TestGraphWindowKeepsAuxiliaryCodeTargetSeparateFromEndpoints",
			},
		},
		{"REQ-PROOFKIT-QUALITY-010", "proofkit.supply-chain-quality.binding-selector-batch-discovery"}: {
			witnessPath: "internal/tools/coveragemetrics/golist_test.go",
			selectors: []string{
				"TestBindingWitnessGoListOrdering",
				"TestGoWitnessListLaunchFailureAndSplitting",
				"TestGoWitnessListNativePackageErrors",
				"TestGoWitnessListNativeRootSelector",
				"TestGoWitnessListNativeSources",
				"TestGoWitnessListPackageErrorsRemainNonEvidence",
				"TestGoWitnessListStreamMapping",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-005", "proofkit.package-boundary.native-text-policy-inventory"}: {
			witnessPath: "internal/tools/textpolicyinput/main_test.go",
			selectors: []string{
				"TestNativeInventoryDeduplicatesUnmergedPaths",
				"TestNativeInventoryEmptyRepository",
				"TestNativeInventoryGitFailuresHaveNoPartialStdout",
				"TestNativeInventoryOmitsBinaryBytesByCaseFoldedSuffix",
				"TestNativeInventoryProjectsGitAndCurrentWorktree",
				"TestNativeInventoryTextPolicyRoundtrip",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-001", "proofkit.agent-workflow.pure-single-admission-owner"}: {
			witnessPath: "internal/command/changeworkflowplan/change_workflow_plan_test.go",
			selectors:   []string{"TestWorkflowPurityPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-002", "proofkit.agent-workflow.stage-prefix-and-terminal-relation"}: {
			witnessPath: "internal/command/changeworkflowplan/state_test.go",
			selectors:   []string{"TestWorkflowStatePredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-003", "proofkit.agent-workflow.total-checkpoint-successor-relation"}: {
			witnessPath: "internal/command/changeworkflowplan/state_test.go",
			selectors:   []string{"TestWorkflowCheckpointPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-004", "proofkit.agent-workflow.review-identity-closure"}: {
			witnessPath: "internal/command/changeworkflowplan/admission_test.go",
			selectors:   []string{"TestWorkflowIdentityPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-005", "proofkit.agent-workflow.reference-closed-bounded-context"}: {
			witnessPath: "internal/command/changeworkflowplan/context_closure_test.go",
			selectors:   []string{"TestWorkflowClosurePredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-006", "proofkit.agent-workflow.no-ambient-authority"}: {
			witnessPath: "internal/command/changeworkflowplan/dependency_test.go",
			selectors:   []string{"TestWorkflowAmbientAuthorityPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-007", "proofkit.agent-workflow.native-evidence-guidance-purity"}: {
			witnessPath: "internal/command/nativeevidenceguidance/dependency_test.go",
			selectors:   []string{"TestGuidanceNoAmbientDependencyPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-007", "proofkit.agent-workflow.native-evidence-guidance-slot-closure"}: {
			witnessPath: "internal/command/nativeevidenceguidance/guidance_test.go",
			selectors:   []string{"TestGuidanceReferenceIsCompactAndOwnerBound", "TestGuidanceSlotPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-008", "proofkit.agent-workflow.bounded-safe-text"}: {
			witnessPath: "internal/command/changeworkflowplan/text_test.go",
			selectors:   []string{"TestWorkflowTerminalTextIsOperationallyComplete", "TestWorkflowTextPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-008", "proofkit.agent-workflow.prompt-coordinate-and-escalation-closure"}: {
			witnessPath: "internal/command/changeworkflowplan/prompt_test.go",
			selectors:   []string{"TestWorkflowPromptPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-009", "proofkit.agent-workflow.cli-presentation-capability-product"}: {
			witnessPath: "internal/app/agent_workflow_command_test.go",
			selectors:   []string{"TestAgentWorkflowCLITruthTable"},
		},
		{"REQ-PROOFKIT-WORKFLOW-009", "proofkit.agent-workflow.style-strip-parity"}: {
			witnessPath: "internal/command/changeworkflowplan/text_test.go",
			selectors:   []string{"TestWorkflowTextProjectionParity"},
		},
		{"REQ-PROOFKIT-WORKFLOW-010", "proofkit.agent-workflow.catalog-prerequisite-causality"}: {
			witnessPath: "internal/command/changeworkflowplan/state_test.go",
			selectors:   []string{"TestWorkflowStatePredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-010", "proofkit.agent-workflow.semantic-owner-minimality"}: {
			witnessPath: "internal/command/nativeevidenceguidance/guidance_test.go",
			selectors:   []string{"TestGuidancePurityPredicates"},
		},
		{"REQ-PROOFKIT-WORKFLOW-010", "proofkit.agent-workflow.semantic-owner-topology"}: {
			witnessPath: "internal/app/agent_workflow_topology_test.go",
			selectors:   []string{"TestAgentWorkflowSemanticOwnerTopology"},
		},
		{"REQ-PROOFKIT-WORKFLOW-011", "proofkit.agent-workflow.installed-carrier-smoke-closure"}: {
			witnessPath: "internal/tools/workflowsmoke/workflow_smoke_test.go",
			selectors: []string{
				"TestRunProcessCustomOutputLimitsAreExact",
				"TestRunProcessRejectsInvalidCustomOutputLimitsBeforeStart",
				"TestVerifyAcceptsApplicationCLI",
				"TestVerifyRejectsCarrierContractMutations",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-011", "proofkit.agent-workflow.public-cli-relation-closure"}: {
			witnessPath: "internal/app/agent_workflow_command_test.go",
			selectors:   []string{"TestAgentWorkflowCLITruthTable"},
		},
		{"REQ-PROOFKIT-WORKFLOW-011", "proofkit.agent-workflow.version-edge-wire-observation"}: {
			witnessPath: "internal/app/agent_workflow_version_edge_test.go",
			selectors:   []string{"TestAgentWorkflowVersionEdgeClosesPublicWireAdditions"},
		},
		{"REQ-PROOFKIT-WORKFLOW-012", "proofkit.agent-workflow.project-state-total-classification"}: {
			witnessPath: "internal/command/projectstatus/projectstatus_test.go",
			selectors: []string{
				"TestEvaluateTotalStateActionTable",
				"TestOutputAdmissionRejectsUnreachableClosureCombination",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-012", "proofkit.agent-workflow.project-state-child-admission-owner"}: {
			witnessPath: "internal/command/projectstatus/dependency_test.go",
			selectors:   []string{"TestProjectStatusDelegatesChildAdmissionToMaterializationOwner"},
		},
		{"REQ-PROOFKIT-WORKFLOW-012", "proofkit.agent-workflow.project-state-child-owner-delegation"}: {
			witnessPath: "internal/command/adoptionmaterialization/project_closure_test.go",
			selectors: []string{
				"TestAdmitMaterializedProjectRoutesEveryManifestArtifactKindThroughItsOwner",
				"TestMaterializedProjectRecordSnapshotDoesNotAliasCallerInput",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-013", "proofkit.agent-workflow.project-state-bounded-inspection"}: {
			witnessPath: "internal/command/projectstatus/inspect_test.go",
			selectors: []string{
				"TestInspectAttemptRejectsFinalRepositoryRootReplacement",
				"TestInspectClassifiesMaterializedProjectWithoutApplicationWrites",
				"TestInspectCleanupFailureDominatesRetryableSnapshotChange",
				"TestInspectCohortValidationClosesCleanEpochABA",
				"TestInspectDeduplicatesRepeatedIssueCodes",
				"TestInspectFailsClosedOnSymlinksAndBoundsWithoutDisclosure",
				"TestInspectHonorsCancellationAfterFinalControlObservation",
				"TestInspectHonorsCancellationBetweenBoundedReads",
				"TestInspectMapsInvalidControlState",
				"TestInspectMapsRecoverableControlState",
				"TestInspectRejectsAdmittedChildrenWithInvalidCrossRecordClosure",
				"TestInspectRejectsCaseAliasedCanonicalRoute",
				"TestInspectRejectsChangingControlEpochAcrossBothAttempts",
				"TestOutOfBoundManifestIdentityIsAClassificationNotByteIdentity",
				"TestReadProjectFileEnforcesAggregateBoundBeforeRead",
				"TestReadProjectFileRejectsSameByteRouteReplacement",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-013", "proofkit.agent-workflow.project-state-control-file-coherence"}: {
			witnessPath: "internal/kernel/repositorytransaction/control_inspection_test.go",
			selectors: []string{
				"TestInspectControlFileRejectsGrowthAfterRoutePreflight",
				"TestInspectControlFileRejectsSameByteRouteReplacement",
				"TestInspectControlStateHashesSymlinkTargetsWithoutDisclosingThem",
				"TestInspectControlStateRejectsClassificationChangeHiddenByPortableNameIdentity",
				"TestInspectControlStateRejectsPartialControlObservations",
				"TestInspectControlStateUsesPortableObservationFields",
				"TestInspectionLeaseDoesNotResolveAReplacementRoot",
				"TestInspectionLeaseExportsOnlyReadOnlyFileCapability",
				"TestInspectionLeaseFileCannotBeReassertedAsMutable",
				"TestInspectionLeasePinsRootAndExcludesCooperativeWriter",
				"TestInspectionLeaseRejectsControlNamespaceCreatedAfterOpen",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-013", "proofkit.agent-workflow.project-state-application-write-free-topology"}: {
			witnessPath: "internal/command/projectstatus/dependency_test.go",
			selectors:   []string{"TestProjectStatusProductionTopologyForbidsRepositoryMutationCalls"},
		},
		{"REQ-PROOFKIT-WORKFLOW-013", "proofkit.agent-workflow.project-state-exact-route-traversal"}: {
			witnessPath: "internal/kernel/rootpath/exact_test.go",
			selectors:   []string{"TestOpenExactRegularFileRejectsFinalComponentABA", "TestOpenExactRegularFileRejectsParentSymlinkABA"},
		},
		{"REQ-PROOFKIT-WORKFLOW-014", "proofkit.agent-workflow.project-next-action-output-closure"}: {
			witnessPath: "internal/command/projectstatus/projectstatus_test.go",
			selectors: []string{
				"TestEvaluateTotalStateActionTable",
				"TestOutputAdmissionRejectsReidentifiedStateActionMismatch",
				"TestTextProjectionIsBoundedAndSemanticallyDerived",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-015", "proofkit.agent-workflow.project-navigation-installed-carriers"}: {
			commandIDs:         []string{"proofkit.go-test", "proofkit.package-artifact"},
			environmentClasses: []string{"local-go", "local-go-python"},
			witnessPath:        "internal/tools/workflowsmoke/workflow_smoke_test.go",
			selectors:          []string{"TestVerifyAcceptsApplicationCLI", "TestVerifyRejectsCarrierContractMutations"},
		},
		{"REQ-PROOFKIT-WORKFLOW-015", "proofkit.agent-workflow.project-navigation-installed-npm-carrier-closure"}: {
			witnessPath: "internal/tools/packageverify/workflow_carrier_test.go",
			selectors:   []string{"TestInstalledNPMWorkflowCarrierClosure"},
		},
		{"REQ-PROOFKIT-WORKFLOW-015", "proofkit.agent-workflow.project-navigation-installed-wheel-carrier-closure"}: {
			witnessPath: "internal/tools/pythonpackage/workflow_carrier_test.go",
			selectors:   []string{"TestInstalledPythonWorkflowCarrierClosure"},
		},
		{"REQ-PROOFKIT-WORKFLOW-015", "proofkit.agent-workflow.project-navigation-public-cli"}: {
			witnessPath: "internal/app/project_status_command_test.go",
			selectors: []string{
				"TestNextCLI",
				"TestProjectStatusCLI",
				"TestProjectStatusCLIHonorsCanceledContextBeforeOutput",
				"TestProjectStatusOutputMatrix",
				"TestProjectStatusTransportFailureUsesOneBoundedWriteWithoutAtomicSinkClaim",
				"TestStatusCLI",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-015", "proofkit.agent-workflow.project-navigation-version-edge"}: {
			witnessPath: "internal/app/project_navigation_version_edge_test.go",
			selectors:   []string{"TestProjectNavigationVersionEdgeClosesPublicRoutes"},
		},
		{"REQ-PROOFKIT-WORKFLOW-018", "proofkit.agent-workflow.integration-installed-carriers"}: {
			commandIDs:         []string{"proofkit.go-test", "proofkit.package-artifact"},
			environmentClasses: []string{"local-go", "local-go-python"},
			witnessPath:        "internal/tools/workflowsmoke/workflow_smoke_test.go",
			selectors:          []string{"TestVerifyAcceptsApplicationCLI", "TestVerifyRejectsCarrierContractMutations"},
		},
		{"REQ-PROOFKIT-WORKFLOW-016", "proofkit.agent-workflow.integration-capability-and-carrier-identity"}: {
			witnessPath: "internal/app/agent_integration_command_test.go",
			selectors:   []string{"TestIntegrationCapabilityIdentityScope", "TestIntegrationSourcesAreCarrierIndependent"},
		},
		{"REQ-PROOFKIT-WORKFLOW-016", "proofkit.agent-workflow.integration-portable-source"}: {
			witnessPath: "internal/command/agentintegration/source_test.go",
			selectors:   []string{"TestSourceBindsPortableConsumedContracts", "TestSourceRejectsUnboundCapabilities"},
		},
		{"REQ-PROOFKIT-WORKFLOW-017", "proofkit.agent-workflow.integration-bounded-read-only-classification"}: {
			witnessPath: "internal/command/agentintegration/check_test.go",
			selectors: []string{
				"TestCheckInvalidRootsAreOperationErrors", "TestCheckPortableAliasesAreOperationErrors", "TestCheckProjectionHasOnlyAdmittedFields",
				"TestCheckRejectsEverySymlinkComponentWithoutFollowing", "TestCheckRejectsZeroDocumentBeforeInspection",
				"TestCheckStatesAreReadOnlyAndPrivate", "TestCheckUsesOneLeaseAndStrictReadBounds",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-017", "proofkit.agent-workflow.integration-fifo-denial"}: {
			witnessPath: "internal/command/agentintegration/check_unix_test.go",
			selectors:   []string{"TestCheckFIFONeverRead"},
		},
		{"REQ-PROOFKIT-WORKFLOW-017", "proofkit.agent-workflow.integration-operational-failure-and-cohort"}: {
			witnessPath: "internal/command/agentintegration/check_test.go",
			selectors: []string{
				"TestCheckCancellationBeforeAndAfterObservation", "TestCheckCleanupFailureInvalidatesEveryState", "TestCheckDetectsChangesWithinAnObservation",
				"TestCheckFileIOAndCleanupFailures", "TestCheckOpenErrorsAreNotMissingOrInvalid", "TestCheckPermissionDeniedIsNotMissing",
				"TestCheckReobservesBytesStateAndOpenedIdentityIndependently",
				"TestCheckRouteWitnessIgnoresUnrelatedSiblingWrites", "TestCheckRouteWitnessRejectsZeroInEveryState",
				"TestCheckVerifiesRootAfterBothObservations",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-017", "proofkit.agent-workflow.integration-complete-route-reobservation"}: {
			witnessPath: "internal/command/agentintegration/check_unix_test.go",
			selectors:   []string{"TestCheckReobservesCompleteRoute"},
		},
		{"REQ-PROOFKIT-WORKFLOW-017", "proofkit.agent-workflow.integration-inspection-route-capability"}: {
			witnessPath: "internal/kernel/repositorytransaction/control_inspection_test.go",
			selectors:   []string{"TestInspectionLeaseObservedOpenPreservesWitnessAndReadCapability", "TestInspectionLeaseObservedRouteBindsRootAndMissingPosition"},
		},
		{"REQ-PROOFKIT-WORKFLOW-017", "proofkit.agent-workflow.integration-opaque-route-observation"}: {
			witnessPath: "internal/kernel/rootpath/observation_unix_test.go",
			selectors: []string{
				"TestObservedOpenBindsRealRouteChangesWithoutSiblingMetadata", "TestObservedOpenPreservesLegacyResultsAndPrivateWitness",
				"TestObservedOpenRejectsAdmissionModeDriftAndCleanup", "TestRouteObservationEqualityBindsEveryOperand",
			},
		},
		{"REQ-PROOFKIT-WORKFLOW-017", "proofkit.agent-workflow.integration-pre-io-cli-admission"}: {
			witnessPath: "internal/app/agent_integration_command_test.go",
			selectors:   []string{"TestIntegrationCheckCLI"},
		},
		{"REQ-PROOFKIT-WORKFLOW-018", "proofkit.agent-workflow.integration-contract-and-route-closure"}: {
			commandIDs:  []string{"proofkit.command-contract-check", "proofkit.go-test"},
			witnessPath: "internal/app/cli_contract_test.go",
			selectors:   []string{"TestCLIContractMatchesDispatcherAndHelp", "TestCLIContractsAreCompleteGeneratedAndWitnessBound", "TestContractMapDecisionTreeHasThreeCells"},
		},
		{"REQ-PROOFKIT-WORKFLOW-018", "proofkit.agent-workflow.integration-public-cli"}: {
			witnessPath: "internal/app/agent_integration_command_test.go",
			selectors:   []string{"TestIntegrationCancellationBeforeOutput", "TestIntegrationCheckCLI", "TestIntegrationCommandsExactRootShapes", "TestIntegrationSourceCLI"},
		},
		{"REQ-PROOFKIT-WORKFLOW-018", "proofkit.agent-workflow.integration-installed-npm-carrier-closure"}: {
			witnessPath: "internal/tools/packageverify/workflow_carrier_test.go",
			selectors:   []string{"TestInstalledNPMWorkflowCarrierClosure"},
		},
		{"REQ-PROOFKIT-WORKFLOW-018", "proofkit.agent-workflow.integration-installed-wheel-carrier-closure"}: {
			witnessPath: "internal/tools/pythonpackage/workflow_carrier_test.go",
			selectors:   []string{"TestInstalledPythonWorkflowCarrierClosure"},
		},
		{"REQ-PROOFKIT-WORKFLOW-018", "proofkit.agent-workflow.integration-version-edge"}: {
			witnessPath: "internal/app/integration_version_edge_test.go",
			selectors:   []string{"TestIntegrationVersionEdgeClosesCompletePublicABIDiff"},
		},
		{"REQ-PROOFKIT-WORKFLOW-018", "proofkit.agent-workflow.integration-public-abi-mutations"}: {
			witnessPath: "internal/app/public_abi_mutation_test.go",
			selectors:   []string{"TestIntegrationVersionEdgeRejectsUndeclaredPublicABIDrift"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-lifecycle-cli"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/app/agent_integration_lifecycle_command_test.go",
			selectors:          []string{"TestIntegrationApplyCLI", "TestIntegrationLifecycleInvocationAndPresentation", "TestIntegrationPlanCLI", "TestIntegrationRecoverCLI"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-lifecycle-npm-carrier"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/tools/packageverify/workflow_carrier_test.go",
			selectors:          []string{"TestInstalledNPMWorkflowCarrierClosure"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-lifecycle-pair-recognition"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/command/agentintegration/lifecycle_test.go",
			selectors:          []string{"TestLifecycleBaselineCanonicalAdmission", "TestLifecyclePairRecognition"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-lifecycle-version-edge"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/app/integration_version_edge_test.go",
			selectors:          []string{"TestManagedIntegrationVersionEdgeClosesDeclaredPublicABIDelta"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-lifecycle-version-edge-mutants"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/app/public_abi_mutation_test.go",
			selectors:          []string{"TestManagedIntegrationVersionEdgeRejectsUndeclaredPublicABIDrift"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-lifecycle-wheel-carrier"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/tools/pythonpackage/workflow_carrier_test.go",
			selectors:          []string{"TestInstalledPythonWorkflowCarrierClosure"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-lifecycle-whole-operation"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/command/agentintegration/lifecycle_test.go",
			selectors:          []string{"TestLifecycleAppliesReplaysAndPreservesNeighbors", "TestLifecycleInterleavedInstallationRequiresReviewedReceipt", "TestLifecycleRejectsChangedIdentityAndLocalEdits"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-recover-busy-stream"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/app/agent_integration_lifecycle_unix_test.go",
			selectors:          []string{"TestIntegrationRecoverBusyCLIIsClassified"},
		},
		{"REQ-PROOFKIT-WORKFLOW-019", "proofkit.agent-workflow.integration-update-effect-oracle"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/tools/workflowsmoke/integration_lifecycle_mutation_test.go",
			selectors:          []string{"TestInstalledLifecycleWitnessRejectsUpdateWithoutEffects"},
		},
		{"REQ-PROOFKIT-WORKFLOW-020", "proofkit.agent-workflow.trajectory-cli-guides"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/app/trajectory_guides_test.go",
			selectors:          []string{"TestNextActionContinuationIsTotalAndExecutable", "TestScenarioGuideBodyMaterializesWithItsBindingRow", "TestSchedulerGuideProjectsTheConnectedBinding", "TestSliceAndDiffGuidesCompareRetainedContexts", "TestTrajectoryInputGuidesAreLazyAndCarrierBound"},
		},
		{"REQ-PROOFKIT-WORKFLOW-020", "proofkit.agent-workflow.trajectory-continuation-owner"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/command/projectstatus/continuation_guide_test.go",
			selectors:          []string{"TestActionContinuationsMatchTheCanonicalActionTable"},
		},
		{"REQ-PROOFKIT-WORKFLOW-020", "proofkit.agent-workflow.trajectory-installed-carriers"}: {
			commandIDs:         []string{"proofkit.go-test", "proofkit.package-artifact"},
			environmentClasses: []string{"local-go", "local-go-python"},
			witnessPath:        "internal/tools/workflowsmoke/trajectory_smoke_test.go",
			selectors:          []string{"TestVerifyProcessAcceptsSourceBuiltBinary", "TestVerifyProcessComposesWorkflowAndTrajectory"},
		},
		{"REQ-PROOFKIT-WORKFLOW-020", "proofkit.agent-workflow.trajectory-route-ledger"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/tools/workflowsmoke/trajectory_ledger_test.go",
			selectors:          []string{"TestTrajectoryLedgerRefusesUnnamedRoutesBeforeExecution"},
		},
		{"REQ-PROOFKIT-WORKFLOW-020", "proofkit.agent-workflow.trajectory-whole-operation"}: {
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			witnessPath:        "internal/tools/workflowsmoke/trajectory_smoke_test.go",
			selectors:          []string{"TestVerifyTrajectoryAcceptsApplicationCLI", "TestVerifyTrajectoryRejectsAcceptedNegativeControls", "TestVerifyTrajectoryRejectsWrongInvalidation", "TestVerifyTrajectoryRequiresCLINamedRoutes"},
		},
		{"REQ-PROOFKIT-PACKAGE-001", "proofkit.package-boundary.root-export-and-deep-import-denial"}: {
			witnessPath: "internal/tools/packageverify/main_test.go",
			selectors:   []string{"TestVerifyRootPackageRejectsEachForbiddenRootEntry"},
		},
		{"REQ-PROOFKIT-PACKAGE-002", "proofkit.package-boundary.launcher-profile-admission"}: {
			witnessPath: "internal/kernel/cliexec/cliexec_test.go",
			selectors:   []string{"TestLauncherProfileAdmissionMatrix"},
		},
		{"REQ-PROOFKIT-PACKAGE-002", "proofkit.package-boundary.generated-command-field-inventory"}: {
			witnessPath: "internal/app/invocation_profile_test.go",
			selectors: []string{
				"TestGeneratedCommandInvocationProfileFieldInventory",
				"TestGeneratedCommandInvocationProfileRouteClosure",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-002", "proofkit.package-boundary.generated-command-caller-preservation"}: {
			witnessPath: "internal/command/gradualadoption/gradualadoption_test.go",
			selectors:   []string{"TestBootstrapPreservesCallerDisplayCommandInGuidancePayload"},
		},
		{"REQ-PROOFKIT-PACKAGE-002", "proofkit.package-boundary.cli-output-root-witnesses"}: {
			witnessPath: "internal/app/cli_abi_test.go",
			selectors: []string{
				"TestAdoptionContractEnvelopeCLIABI",
				"TestAgentRouteEnvelopeModesUseExactRootShapes",
				"TestRequirementAuthoringPlanOutputUsesVersionedRootShape",
				"TestSelfCheckOutputUsesExactRootShape",
				"TestStandaloneMultiVariantCommandsUseExactRootShapes",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-002", "proofkit.package-boundary.project-status-output-root-witnesses"}: {
			witnessPath: "internal/app/project_status_command_test.go",
			selectors: []string{
				"TestNextOutputUsesExactRootShape",
				"TestStatusOutputUsesExactRootShape",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-002", "proofkit.package-boundary.adoption-materialization-output-root-witnesses"}: {
			witnessPath: "internal/app/adoption_materialization_command_test.go",
			selectors: []string{
				"TestAdoptMaterializeApplyOutputUsesExactRootShape",
				"TestAdoptMaterializePlanOutputUsesExactRootShape",
				"TestAdoptMaterializeRecoverOutputUsesExactRootShape",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-003", "proofkit.package-boundary.outside-consumer-artifact"}: {
			witnessPath: "internal/tools/packageverify/main_test.go",
			selectors: []string{
				"TestExactTarballOnboardingTrace",
				"TestInstalledCommandRouteBijectionBindsCommandIdentity",
				"TestInstalledNPMCarrierIsExactRegularTarballProjection",
				"TestVerifyPackedOwnerRecordsRejectsSourceArtifactContentDrift",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-004", "proofkit.package-boundary.ci-receipt-anchor"}: {
			witnessPath: "scripts/validate-self-hosting-receipts_test.go",
			selectors: []string{
				"TestReceiptIDKeepsLocalAndCIIdentitiesDistinct",
				"TestRunInvokesEveryRequiredSelfHostingAdmissionBoundary",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-004", "proofkit.package-boundary.self-hosting-report-verdict"}: {
			witnessPath: "scripts/validate-self-hosting-receipts_test.go",
			selectors:   []string{"TestRunProofkitVerdictCases"},
		},
		{"REQ-PROOFKIT-PACKAGE-005", "proofkit.package-boundary.merge-critical-runtime-preconditions"}: {
			witnessPath: "scripts/workflow_runtime_preconditions_test.go",
			selectors:   []string{"TestCISourceQualityInstallsPythonBeforeLifecycleTests"},
		},
		{"REQ-PROOFKIT-PACKAGE-006", "proofkit.package-boundary.python-wheel-candidate"}: {
			witnessPath: "scripts/validate-self-hosting-receipts_test.go",
			selectors:   []string{"TestPythonArtifactRefsRejectEachWheelIdentityDefect"},
		},
		{"REQ-PROOFKIT-PACKAGE-006", "proofkit.package-boundary.python-minimum-witness-plan"}: {
			witnessPath:        "internal/app/self_hosting_python_minimum_test.go",
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			selectors: []string{
				"TestSelfHostingPythonMinimumRequiresExplicitCatalog",
				"TestSelfHostingPythonMinimumWitnessPlanClosure",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-006", "proofkit.package-boundary.python-minimum-receipt-isolation"}: {
			witnessPath:        "internal/command/specproofbundleadmission/linkage_relation_test.go",
			commandIDs:         []string{"proofkit.go-test"},
			environmentClasses: []string{"local-go"},
			selectors:          []string{"TestMinimumRuntimeRejectsAggregatePackageReceipt"},
		},
		{"REQ-PROOFKIT-PACKAGE-006", "proofkit.package-boundary.python-wheel-generated-continuation"}: {
			witnessPath: "internal/tools/pythonpackage/continuation_test.go",
			selectors: []string{
				"TestExactDisplayedRouteOperandsRejectsWhitespaceAndExpansionMutants",
				"TestInstalledPythonCarrierRejectsContractReplacementRemovalAndSymlink",
				"TestInstalledPythonCommandRoutesRequireExactContractBijection",
				"TestInstalledWheelContinuationUsesExactPythonModuleProfileWithoutNPM",
				"TestPipInstallArgumentsAreIsolatedAndOffline",
				"TestPythonVerificationEnvironmentRemovesAmbientImportControls",
			},
		},
		{"REQ-PROOFKIT-PACKAGE-007", "proofkit.package-boundary.package-public-docs-no-mutable-release-facts"}: {
			witnessPath: "internal/tools/packageverify/main_test.go",
			selectors:   []string{"TestVerifyNoStalePackageDocsRejectsMutableReleaseFactsInMarkdown"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.cli-abi-golden"}: {
			witnessPath: "internal/app/cli_abi_test.go",
			selectors: []string{
				"TestAdoptionContractEnvelopeCLIABI",
				"TestAgentRouteEnvelopeModesUseExactRootShapes",
				"TestRequiredInputCommandsRouteStructuralErrorsByMode",
				"TestRequirementAuthoringPlanOutputUsesVersionedRootShape",
				"TestRequirementBrowserOneShotCLIOutputVariants",
				"TestSelfCheckOutputUsesExactRootShape",
				"TestStandaloneMultiVariantCommandsUseExactRootShapes",
			},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.project-status-cli-abi"}: {
			witnessPath: "internal/app/project_status_command_test.go",
			selectors: []string{
				"TestNextOutputUsesExactRootShape",
				"TestStatusOutputUsesExactRootShape",
			},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.adoption-materialization-cli-abi"}: {
			witnessPath: "internal/app/adoption_materialization_command_test.go",
			selectors: []string{
				"TestAdoptMaterializeApplyOutputUsesExactRootShape",
				"TestAdoptMaterializePlanOutputUsesExactRootShape",
				"TestAdoptMaterializeRecoverOutputUsesExactRootShape",
			},
		},
		{"REQ-PROOFKIT-QUALITY-001", "proofkit.supply-chain-quality.release-attestation-wiring"}: {
			witnessPath: "scripts/validate-self-hosting-receipts_test.go",
			selectors:   []string{"TestReleaseWorkflowRetainsReleaseAssetAndPostCreateEvidenceClosure"},
		},
		{"REQ-PROOFKIT-QUALITY-001", "proofkit.supply-chain-quality.retained-evidence-manifest"}: {
			witnessPath: "internal/tools/retainedevidence/manifest_test.go",
			selectors: []string{
				"TestManifestRejectsUnboundAttestationAndSymlink",
				"TestManifestUsesDownloadableArtifactPaths",
			},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.cli-contract-topology"}: {
			witnessPath: "internal/app/cli_contract_test.go",
			selectors: []string{
				"TestCLIConditionModelClosesAdoptionOutputRoutes",
				"TestCommandDescriptorContractParityRejectsMutations",
			},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.cli-output-witness-contract"}: {
			witnessPath: "internal/app/cli_output_witness_contract_test.go",
			selectors:   []string{"TestRootDistinctOutputWitnessBindingsAreExact"},
		},
		{"REQ-PROOFKIT-QUALITY-004", "proofkit.supply-chain-quality.cli-output-schema-evolution"}: {
			witnessPath: "internal/app/cli_contract_test.go",
			selectors:   []string{"TestRequirementCoverageViewBreakingRootUsesVersionedOutputContract"},
		},
		{"REQ-PROOFKIT-QUALITY-005", "proofkit.supply-chain-quality.codeql-permission-separation"}: {
			witnessPath: "scripts/workflow_security_scanner_oracles_test.go",
			selectors:   []string{"TestSecurityScannerWorkflowsSeparateProviderPublicationPermissions"},
		},
		{"REQ-PROOFKIT-QUALITY-006", "proofkit.supply-chain-quality.osv-permission-separation"}: {
			witnessPath: "scripts/workflow_security_scanner_oracles_test.go",
			selectors: []string{
				"TestOSVSourceScanFailsForEveryNonzeroScannerStatus",
				"TestSecurityScannerWorkflowsSeparateProviderPublicationPermissions",
			},
		},
		{"REQ-PROOFKIT-QUALITY-007", "proofkit.supply-chain-quality.scorecard-permission-and-publication-inputs"}: {
			witnessPath: "scripts/workflow_security_scanner_oracles_test.go",
			selectors: []string{
				"TestScorecardPublicPublishDeclaresRequiredOutputInputs",
				"TestSecurityScannerWorkflowsSeparateProviderPublicationPermissions",
			},
		},
		{"REQ-PROOFKIT-QUALITY-010", "proofkit.supply-chain-quality.artifact-file-boundary"}: {
			witnessPath: "internal/tools/artifactfile/file_test.go",
			selectors: []string{
				"TestOperationsRejectFinalSymlinkWithoutTargetMutation",
				"TestOperationsRejectSymlinkComponentsWithoutOutsideMutation",
				"TestReadBoundedRejectsUnrepresentableLimit",
				"TestWriteReadAndRemoveRoundTrip",
			},
		},
		{"REQ-PROOFKIT-QUALITY-010", "proofkit.supply-chain-quality.artifact-file-nonblocking-open"}: {
			witnessPath: "internal/tools/artifactfile/file_unix_test.go",
			selectors:   []string{"TestReadBoundedRejectsFIFOWithoutBlocking"},
		},
		{"REQ-PROOFKIT-QUALITY-010", "proofkit.supply-chain-quality.coverage-metrics"}: {
			witnessPath: "internal/tools/coveragemetrics/main_test.go",
			selectors: []string{
				"TestEachCommandRouteClosureConjunctHasIndependentFalsifier",
				"TestEachLinkageDeadZoneConjunctHasIndependentFalsifier",
				"TestInvalidateMetricsFileRejectsSymlinkParentWithoutDeletingOutsideFile",
				"TestWriteMetricsFileRejectsSymlinkEscapeWithoutMutation",
			},
		},
		{"REQ-PROOFKIT-QUALITY-010", "proofkit.supply-chain-quality.command-oracle-execution-ledger"}: {
			witnessPath: "internal/tools/commandoracle/execute_test.go",
			selectors: []string{
				"TestCommandStderrCompletionAndDeadlineOrdering",
				"TestCommandStderrUnexpectedClosedReaderIsNotSuccess",
				"TestExecuteBindsMaterializedSourceCandidatesAndRuntimeEvents",
				"TestRunGoTestCommandHeldStderrAbort",
				"TestRunGoTestCommandHeldStderrCompletion",
				"TestRunGoTestCommandRejectsHeldStderrWaitDelay",
				"TestRunGoTestCommandRetainsSanitizedStderrFailures",
				"TestRunGoTestCommandStartFailure",
				"TestRunGoTestCommandStderrCompletion",
				"TestRunGoTestCommandTerminatesImmediatelyWhenStderrExceedsBound",
				"TestRunGoTestsDoesNotExecuteCrossPackageNameMatches",
				"TestRunGoTestsTerminatesOnContextDeadline",
				"TestValidateCurrentRejectsProducerUnreachableCandidateProjection",
				"TestWaitGoTestCommandExpiredOverflowTerminatesOnce",
			},
		},
		{"REQ-PROOFKIT-QUALITY-010", "proofkit.supply-chain-quality.command-oracle-counterfeit-corpus"}: {
			witnessPath: "internal/tools/commandoracle/corpus_test.go",
			selectors: []string{
				"TestCounterfeitCorpusClosesRequiredAxes",
				"TestCounterfeitCorpusClosureRejectsMissingRequiredAxes",
				"TestEachCounterfeitCaseProducesItsCheckedInDecision",
			},
		},
		{"REQ-PROOFKIT-QUALITY-010", "proofkit.supply-chain-quality.command-oracle-source-snapshot"}: {
			witnessPath: "internal/tools/repositorysnapshot/snapshot_test.go",
			selectors: []string{
				"TestCaptureContextTerminatesCanceledGitProcessGroup",
				"TestCaptureContextTerminatesGitProcessGroupOnOutputOverflow",
				"TestCaptureRejectsSuccessfulGitDiagnosticsWithoutEcho",
				"TestMaterializeBindsCopiedBytesAndRejectsLiveMutation",
				"TestMaterializeRejectsSymlinkAndNonEmptyDestination",
				"TestMaterializeRejectsSymlinkedDestinationInsideSource",
				"TestValidRevisionAdmitsOnlyGitObjectIdentityAndOptionalSnapshotDigest",
				"TestValidateMaterializedRejectsSurplusFile",
			},
		},
		{"REQ-PROOFKIT-QUALITY-010", "proofkit.supply-chain-quality.binding-selector-executability"}: {
			witnessPath: "internal/tools/coveragemetrics/main_test.go",
			selectors: []string{
				"TestBindingWitnessSelectorsAcceptUnnamedGoTestParameter",
				"TestBindingWitnessSelectorsRejectInvalidGoTestSignature",
				"TestBindingWitnessSelectorsRejectMissingSemanticOwner",
				"TestBindingWitnessSelectorsRejectNonTestAndBuildExcludedFiles",
				"TestBindingWitnessSelectorsRejectVacuousTestBody",
				"TestBindingWitnessSelectorsRequireExactCriticalInventories",
			},
		},
		{"REQ-PROOFKIT-QUALITY-011", "proofkit.supply-chain-quality.ci-required-aggregate-exactness"}: {
			witnessPath: "scripts/workflow_package_gate_oracle_test.go",
			selectors: []string{
				"TestCIRequiredAggregateRejectsExecutionOverrides",
				"TestCIRequiredAggregateRejectsNeutralizedScript",
				"TestCIRequiredAggregateRejectsPlatformSmokeSubstitution",
				"TestCIWorkflowDeclaresFailClosedRequiredAggregate",
			},
		},
		{"REQ-PROOFKIT-QUALITY-011", "proofkit.supply-chain-quality.go-dependency-consistency-gates"}: {
			witnessPath: "scripts/workflow_source_oracles_test.go",
			selectors: []string{
				"TestGoDependencyGateFailurePropagation",
				"TestGoDependencyGateWiring",
			},
		},
		{"REQ-PROOFKIT-QUALITY-011", "proofkit.supply-chain-quality.workflow-fixture-fidelity"}: {
			witnessPath: "scripts/workflow_oracle_support_test.go",
			selectors: []string{
				"TestWorkflowClonePreservesDecodedOwners",
				"TestWorkflowClonePreservesPresenceAndIsolation",
			},
		},
		{"REQ-PROOFKIT-QUALITY-013", "proofkit.supply-chain-quality.workflow-package-gate-oracle"}: {
			witnessPath: "scripts/workflow_package_gate_oracle_test.go",
			selectors: []string{
				"TestCIWorkflowDeclaresFailClosedRequiredAggregate",
				"TestNeedsListNormalizesStringAndList",
				"TestPackageGateWorkflowOracleAcceptsOwnerCIAndReleaseWorkflows",
				"TestPackageGateWorkflowOracleAdmitsAlwaysWithNeedSuccess",
				"TestPackageGateWorkflowOracleAdmitsLaterAlwaysWithSuccess",
				"TestPackageGateWorkflowOracleAdmitsPrivateAttestationBypass",
				"TestPackageGateWorkflowOracleRejectsAlwaysWithoutNeedSuccess",
				"TestPackageGateWorkflowOracleRejectsDisabledAndShadowedEvidence",
				"TestPackageGateWorkflowOracleRejectsDuplicatePriorStepName",
				"TestPackageGateWorkflowOracleRejectsExecutionOverrides",
				"TestPackageGateWorkflowOracleRejectsLateRequiredPriorStep",
				"TestPackageGateWorkflowOracleRejectsMissingWorkflowPermissionFloor",
				"TestPackageGateWorkflowOracleRejectsNeedSuccessBypass",
				"TestPackageGateWorkflowOracleRejectsRequiredPriorExecutionOverride",
				"TestPackageGateWorkflowOracleRejectsUnusedAllowedStepEnvironment",
				"TestPackageGateWorkflowOracleRejectsWrongPriorStepCommand",
				"TestWorkflowGuardExpressionsRejectNeutralization",
			},
		},
		{"REQ-PROOFKIT-QUALITY-016", "proofkit.supply-chain-quality.release-platform-python-wheels"}: {
			witnessPath: "internal/tools/pythonpackage/metadata_test.go",
			selectors: []string{
				"TestREADMEPlatformAndPythonProjection",
				"TestReleaseTargetsProjectExactPythonWheelMetadata",
				"TestVerifyWheelContentsRequiresExactWheelMetadata",
			},
		},
		{"REQ-PROOFKIT-QUALITY-019", "proofkit.supply-chain-quality.installed-package-json-abi-smoke"}: {
			witnessPath: "internal/tools/packageverify/main_test.go",
			selectors: []string{
				"TestExactTarballOnboardingTrace",
				"TestInstalledInvocationRequiresAuthoredOrderAndExactCommandToken",
				"TestInstalledNPMCarrierIsExactRegularTarballProjection",
				"TestInstalledREADMEFirstInputPreservesJSONExampleBytes",
				"TestInstalledREADMEFirstInputUsesBoundedLiteralShellWords",
				"TestLiteralShellWordsConsumesLongBackslashRun",
				"TestOnboardingTraceCoversEveryDiscoveredPresetAndREADMEInput",
				"TestVerifyPackedOwnerRecordsRejectsSourceArtifactContentDrift",
			},
		},
		{"REQ-PROOFKIT-QUALITY-023", "proofkit.supply-chain-quality.release-closeout-npm-byte-admission"}: {
			witnessPath: "internal/tools/releasecloseoutinput/main_test.go",
			selectors: []string{
				"TestBuildInputFailsClosedForEachBlockingEvidenceClass",
				"TestPackRecordBytesMatchEnforcesByteLimit",
			},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.release-manifest-json-abi-registry-evidence"}: {
			witnessPath: "internal/tools/releasemanifest/main_test.go",
			selectors: []string{
				"TestNPMRegistryAuthorityFlowsFromAdmittedFileToPublishedChannel",
				"TestNPMRegistryPublicationRequiresTypedAuthorityEvidence",
			},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.npm-registry-authority-producer"}: {
			witnessPath: "internal/tools/npmregistry/main_test.go",
			selectors: []string{
				"TestRunBuildsCanonicalTypedRegistryEvidence",
				"TestRunRejectsRegistryPackageSetSubstitution",
			},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.npm-registry-workflow-delegation"}: {
			witnessPath: "scripts/validate-self-hosting-receipts_test.go",
			selectors:   []string{"TestReleaseWorkflowDelegatesNPMRegistryEvidenceToRepositoryOwner"},
		},
		{"REQ-PROOFKIT-QUALITY-022", "proofkit.supply-chain-quality.browser-failure-diagnostics-retention"}: {
			witnessPath: "scripts/workflow_browser_runtime_oracle_test.go",
			selectors:   []string{"TestCIBrowserRuntimeRetainsFailureDiagnosticsWithoutPublishingProof"},
		},
		{"REQ-PROOFKIT-QUALITY-023", "proofkit.supply-chain-quality.python-wheel-platform-byte-compatibility"}: {
			witnessPath: "internal/tools/pythonpackage/metadata_test.go",
			selectors: []string{
				"TestMachOMinimumMacOSAcceptsLegacyVersionCommand",
				"TestMachOMinimumMacOSRejectsTruncatedBuildVersion",
				"TestVerifyWheelContentsAcceptsDarwinTagAtOrAboveMachOMinimum",
				"TestVerifyWheelContentsRejectsDarwinTagBelowMachOMinimum",
			},
		},
		{"REQ-PROOFKIT-QUALITY-023", "proofkit.supply-chain-quality.python-wheel-resource-bounds"}: {
			witnessPath: "internal/tools/pythonpackage/metadata_test.go",
			selectors: []string{
				"TestVerifyWheelContentsRejectsOversizedCompressedEntryBeforeDecompression",
				"TestVerifyWheelContentsRejectsOversizedEntryBeforeDecompression",
			},
		},
		{"REQ-PROOFKIT-QUALITY-023", "proofkit.supply-chain-quality.python-wheel-zip-version"}: {
			witnessPath: "internal/tools/pythonpackage/wheel_zip_version_test.go",
			selectors:   []string{"TestWheelDeflateReaderVersions"},
		},
		{"REQ-PROOFKIT-QUALITY-023", "proofkit.supply-chain-quality.wrapper-platform-bijection"}: {
			witnessPath: "internal/tools/packagebuild/main_test.go",
			selectors:   []string{"TestWrapperScriptRoutesEveryReleasePlatformTarget"},
		},
		{"REQ-PROOFKIT-QUALITY-015", "proofkit.supply-chain-quality.release-closeout-completion-criteria"}: {
			witnessPath: "internal/tools/releasecloseoutinput/main_test.go",
			selectors: []string{
				"TestBuildInputFailsClosedForEachBlockingEvidenceClass",
				"TestBuildInputRejectsSymlinkedReleaseMetadata",
				"TestCloseoutBindsCurrentAttemptToPublicArchive",
				"TestCloseoutManifestBindsAdmittedArtifacts",
				"TestCloseoutRequiresRegistryInstallEvidence",
				"TestSelfEvidenceInvokesCurrentCommandOracleOwner",
				"TestSelfEvidenceRejectsProducerUnreachableCommandOracleRef",
			},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.release-change-record-projection"}: {
			witnessPath: "internal/tools/releasechange/record_test.go",
			selectors: []string{
				"TestAdmitEnforcesVersionedChangeClass",
				"TestCurrentChangeRecordNamesReviewedSemanticChanges",
				"TestRenderStatesPreOneExactPinPolicy",
			},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.retained-evidence-artifact-topology"}: {
			witnessPath: "internal/tools/retainedevidence/manifest_test.go",
			selectors:   []string{"TestVerifyRejectsManifestAddressDrift"},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.release-closeout-change-record"}: {
			witnessPath: "internal/tools/releasecloseoutinput/main_test.go",
			selectors:   []string{"TestBuildInputFailsClosedForEachBlockingEvidenceClass"},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.release-predecessor-lineage"}: {
			witnessPath: "internal/tools/releasepreflight/main_test.go",
			selectors: []string{
				"TestRunNPMLineageUsesAdmittedRecordAndProviderIdentity",
				"TestValidateNPMReleaseLineage",
			},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.npm-registry-absence"}: {
			witnessPath: "internal/tools/releasepreflight/main_test.go",
			selectors: []string{
				"TestReleaseWorkflowAdmitsNPMAbsenceOnlyAfterFailedView",
				"TestReleaseWorkflowExecutesNPMAbsenceBranches",
				"TestRunNPMAbsenceAdmitsOnlyStructuredE404",
			},
		},
		{"REQ-PROOFKIT-QUALITY-024", "proofkit.supply-chain-quality.release-predecessor-lineage-workflow"}: {
			witnessPath: "scripts/validate-self-hosting-receipts_test.go",
			selectors:   []string{"TestReleaseWorkflowCandidateEvidenceAllowsExistingNPMByteMatch"},
		},
		{"REQ-PROOFKIT-QUALITY-025", "proofkit.supply-chain-quality.workflow-source-oracles"}: {
			witnessPath: "scripts/workflow_source_oracles_test.go",
			selectors: []string{
				"TestExistingReleasePathIsReadOnlyAndFailsOnDrift",
				"TestWorkflowClosedKeyAdmission",
				"TestWorkflowExternalActionsUseFullCommitSHAs",
			},
		},
		{"REQ-PROOFKIT-QUALITY-025", "proofkit.supply-chain-quality.workflow-container-digest-pins"}: {
			witnessPath: "scripts/workflow_browser_visual_oracle_test.go",
			selectors:   []string{"TestWorkflowContainerImagesArePinnedByDigest"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-reference-inventory"}: {
			witnessPath: "internal/tools/browserproofverify/visual_inventory_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{
				"TestBrowserVisualScriptIsSeparateFromThePackageGate",
				"TestCommittedVisualReferencesAreDigestsBoundToTheRecordedEnvironment",
				"TestVisualInventoryIsTheExactViewEngineSchemeWidthProduct",
				"TestVisualReferenceInventoryRefusesEveryIntegrityMutant",
				"TestVisualReferencesStayOutsideThePackage",
			},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-environment-toolchain-binding"}: {
			witnessPath: "internal/tools/browserproofverify/visual_inventory_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestVisualEnvironmentBindsThePinnedPlaywrightToolchain"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-proof-record"}: {
			witnessPath: "internal/tools/browserproofverify/visual_record_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{
				"TestVisualProofRunWritesNoRecordOnFailureOrRequiredUnverified",
				"TestVisualRecordAdmitsOnlyConsistentPassedOrUnverifiedStates",
			},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-reference-admission"}: {
			witnessPath: "internal/tools/browserproofverify/visual_inventory_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestVisualReferenceAdmissionFromRunRefusesEveryUnadmissibleRun"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-readme-project"}: {
			witnessPath: "internal/testsupport/browserfixture/readme_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestReadmeProjectMaterializesAnAdmittedViewProject"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-ci-reference-environment"}: {
			witnessPath: "scripts/workflow_browser_visual_oracle_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{
				"TestCIBrowserVisualRejectsWeakenedReferenceGate",
				"TestCIBrowserVisualRunsTheRecordedReferenceEnvironment",
			},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.design-token-owner"}: {
			witnessPath: "internal/command/requirementbrowser/design_token_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestStaticAndWorkspaceViewsConsumeTheOneTokenStylesheet"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.design-token-route"}: {
			witnessPath: "internal/command/requirementbrowser/workspace_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestWorkspaceAssetsHaveExactSecureHTTPContract"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.design-token-literal-grammar"}: {
			witnessPath: "internal/command/requirementbrowser/design_token_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{
				"TestDesignTokenGrammarAdmitsTheShippedStyleOwners",
				"TestDesignTokenGrammarRefusesEveryRuleMutant",
			},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.design-token-categories"}: {
			witnessPath: "internal/command/requirementbrowser/design_token_category_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestEveryDesignTokenCategoryIsUsedByBothStyleOwners"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-readme-screenshot"}: {
			witnessPath: "scripts/browser-visual-references.test.mjs",
			commandIDs:  []string{"proofkit.browser-check"}, environmentClasses: []string{"local-node-browser"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-exact-comparator"}: {
			witnessPath: "scripts/browser-visual-references.test.mjs",
			commandIDs:  []string{"proofkit.browser-check"}, environmentClasses: []string{"local-node-browser"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.visual-reference-gate"}: {
			witnessPath: "tests/visual/references.spec.mjs",
			commandIDs:  []string{"proofkit.browser-visual"}, environmentClasses: []string{"container-linux-arm64-browser"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.accessibility-matrix-static"}: {
			witnessPath: "tests/matrix/static/cells.spec.mjs",
			commandIDs:  []string{"proofkit.browser-matrix-static"}, environmentClasses: []string{"container-linux-arm64-browser"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.accessibility-matrix-workspace"}: {
			witnessPath: "tests/matrix/workspace/cells.spec.mjs",
			commandIDs:  []string{"proofkit.browser-matrix-workspace"}, environmentClasses: []string{"container-linux-arm64-browser"},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.accessibility-matrix-record"}: {
			witnessPath: "internal/tools/browserproofverify/matrix_record_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{
				"TestBrowserMatrixScriptsAreSeparateFromThePackageGate",
				"TestMatrixInventoryIsTheExactCellProduct",
				"TestMatrixProofKindsRequireTheReferenceEnvironmentAndPassedRecords",
				"TestMatrixRecordAdmitsOnlyAPassedRecordOfItsFamily",
			},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.accessibility-matrix-ci"}: {
			witnessPath: "scripts/workflow_browser_matrix_oracle_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{
				"TestCIBrowserMatrixRejectsWeakenedMatrixGate",
				"TestCIBrowserMatrixRunsBothFamiliesInTheReferenceEnvironment",
			},
		},
		{"REQ-PROOFKIT-QUALITY-028", "proofkit.supply-chain-quality.accessibility-matrix-coverage-gap-fixture"}: {
			witnessPath: "internal/testsupport/browserfixture/coverage_test.go",
			commandIDs:  []string{"proofkit.go-test"}, environmentClasses: []string{"local-go"},
			selectors: []string{"TestCoverageGapInputRendersAnUncoveredRequirementAsAFailure"},
		},
		{"REQ-PROOFKIT-SPEC-011", "proofkit.spec-proof-core.adoption-contract-envelope-cli-abi"}: {
			witnessPath: "internal/app/cli_abi_test.go",
			selectors:   []string{"TestAdoptionContractEnvelopeCLIABI"},
		},
		{"REQ-PROOFKIT-SPEC-007", "proofkit.spec-proof-core.canonical-command-input-admission"}: {
			witnessPath: "internal/app/command_coverage_test.go",
			selectors:   []string{"TestRequiredInputCommandsRejectMalformedCallerRecords"},
		},
		{"REQ-PROOFKIT-SPEC-007", "proofkit.spec-proof-core.canonical-input-admission"}: {
			witnessPath: "internal/kernel/admission/json_test.go",
			selectors:   []string{"TestDecodeTypedJSONUsesStrictAdmission"},
		},
		{"REQ-PROOFKIT-SPEC-013", "proofkit.spec-proof-core.receipt-trust-status-vocabulary-admission"}: {
			witnessPath: "internal/command/receipttrustclass/receipt_trust_class_test.go",
			selectors:   []string{"TestBuildRejectsHigherRankThatWeakensMinimumTrustSemantics"},
		},
		{"REQ-PROOFKIT-SPEC-021", "proofkit.spec-proof-core.requirement-browser-one-shot-cleanup"}: {
			witnessPath: "internal/command/requirementbrowser/server_test.go",
			selectors: []string{
				"TestServeOneShotDoesNotReadCompletedDoneTwice",
				"TestServeOneShotReturnsCleanupFailuresWithoutWritingTerminalPacket",
				"TestServeOneShotWaitsForDoneBeforeWritingTerminalPacket",
			},
		},
		{"REQ-PROOFKIT-SPEC-006", "proofkit.spec-proof-core.test-inventory-and-coverage-view"}: {
			witnessPath: "internal/command/requirementcoverageview/output_closure_test.go",
			selectors: []string{
				"TestAdmitOutputRejectsCompactProjectionDrift",
				"TestAdmitOutputRejectsMissingInverseParentProjection",
				"TestAdmitOutputRejectsNonCanonicalWireProjectionText",
				"TestAdmitOutputRejectsRemovedValidUnmappedInventoryEntry",
				"TestAdmitOutputReplaysFailedInventoryQualitySemantics",
				"TestAdmitOutputReplaysFullRepositorySourceOwnerScopeFailures",
				"TestAdmitOutputReplaysOwnerScopeFailures",
				"TestAdmitOutputRequiresEveryCoverageBasisField",
				"TestAdmitOutputRequiresEveryDeclaredRootField",
				"TestAdmitOutputRequiresModeOwnedIdentity",
				"TestAdmitOutputRetainsFailedInventoryEntriesWithoutProjectedParents",
				"TestAdmitOutputValidatesEveryCoverageRowMetadataField",
				"TestCompactCoverageReadmissionRequiresExactRouteIDs",
				"TestCoverageDeadZonesAccountForUnmappedTests",
				"TestCoverageDeadZonesKeepSurfaceKind",
				"TestCoverageReadmissionReplaysDeadZoneRelations",
				"TestCoverageReadmissionUsesBindingWitnessKinds",
				"TestCoverageReadmissionUsesTypedPaths",
				"TestStructuredCoveragePreservesScenarioWitnessPairs",
				"TestStructuredCoverageReadmissionRequiresCommandRoutes",
				"TestStructuredCoverageRequiresReportWideSharedCommandEnvironment",
			},
		},
		{"REQ-PROOFKIT-SPEC-006", "proofkit.spec-proof-core.declared-route-mapping-without-assurance"}: {
			witnessPath: "internal/command/requirementcoverageview/requirementcoverageview_test.go",
			selectors:   []string{"TestBuildJSONMissingSelectorRemainsMappingOnly"},
		},
		{"REQ-PROOFKIT-SPEC-012", "proofkit.spec-proof-core.requirement-authoring-ref-provenance"}: {
			witnessPath: "internal/command/requirementauthoringplan/requirement_authoring_plan_test.go",
			selectors:   []string{"TestBuildPreservesDigestBoundAuthoringRefIdentity"},
		},
		{"REQ-PROOFKIT-SPEC-026", "proofkit.spec-proof-core.agent-route-brief-cli-abi"}: {
			witnessPath: "internal/app/cli_abi_test.go",
			selectors:   []string{"TestAgentRouteEnvelopeModesUseExactRootShapes"},
		},
		{"REQ-PROOFKIT-SPEC-026", "proofkit.spec-proof-core.agent-route-brief-projection"}: {
			witnessPath: "internal/command/agentroute/brief_test.go",
			selectors: []string{
				"TestAgentBriefBindsLauncherContextThatAffectsReportDigest",
				"TestAgentBriefClosesEverySelectedCommandInputReference",
				"TestAgentBriefCompactsAtDeclaredByteBoundary",
				"TestAgentBriefIsBoundedAndFullEnvelopeRemainsAvailable",
				"TestAgentBriefNamesCompleteInputBundleBlocker",
				"TestAgentBriefPreservesBlockedRouteOmissionsAndUnknownReportBlockers",
				"TestBriefBlockerBoundDominatesMapMaterialization",
				"TestBuildEnvelopeCapsBlockersAndCountsOmittedDetails",
				"TestBuildEnvelopeCompactsOversizedArgvWithoutLosingActionIdentity",
			},
		},
		{"REQ-PROOFKIT-SPEC-026", "proofkit.spec-proof-core.agent-route-flag-pre-read-admission"}: {
			witnessPath: "internal/app/app_test.go",
			selectors:   []string{"TestAgentRouteModeAdmissionPrecedesInputRead"},
		},
		{"REQ-PROOFKIT-SPEC-026", "proofkit.spec-proof-core.agent-route-report-contract-closure"}: {
			witnessPath: "internal/app/cli_contract_test.go",
			selectors:   []string{"TestAgentRouteOutputContractPreservesReportSemantics"},
		},
		{"REQ-PROOFKIT-SPEC-026", "proofkit.spec-proof-core.agent-route-brief-version-edge"}: {
			witnessPath: "internal/app/agent_route_version_edge_test.go",
			selectors:   []string{"TestAgentRouteVersionEdgeClosesBriefDefaultMigration"},
		},
		{"REQ-PROOFKIT-SPEC-026", "proofkit.spec-proof-core.agent-route-materialized-ref-admission"}: {
			witnessPath: "internal/command/agentroute/agentroute_test.go",
			selectors:   []string{"TestBuildRejectsStdinTransportSentinelAsArtifactReference"},
		},
		{"REQ-PROOFKIT-SPEC-028", "proofkit.spec-proof-core.adoption-inventory-boundary"}: {
			witnessPath: "internal/command/repositoryinventory/repositoryinventory_test.go",
			selectors: []string{
				"TestCatalogRolePolicyIsExact",
				"TestInventoryIdentityBindsEverySemanticOperand",
				"TestInventoryOutputByteLimitIsExact",
				"TestReadRootInventoryClassifiesPartialBatchesWithoutRetainingUnknownNames",
				"TestScanDoesNotFollowUnknownSymlink",
				"TestScanEnforcesPreflightBoundsAndExplicitOmissions",
				"TestScanPolicyBoundariesAreExact",
				"TestScanProducesBoundedClosedInventory",
				"TestScanRejectsRecognizedSymlinkWithoutReadingTarget",
				"TestUnsupportedPlatformFailsBeforeOpeningRepositoryRoot",
			},
		},
		{"REQ-PROOFKIT-SPEC-028", "proofkit.spec-proof-core.adoption-inventory-nonblocking-open"}: {
			witnessPath: "internal/command/repositoryinventory/fifo_unix_test.go",
			selectors:   []string{"TestScanRejectsFIFOReplacementWithoutBlocking"},
		},
		{"REQ-PROOFKIT-SPEC-029", "proofkit.spec-proof-core.adoption-plan-authority-closure"}: {
			witnessPath: "internal/command/adoptionplan/adoptionplan_test.go",
			selectors: []string{
				"TestBuildRejectsUnknownIntentPresetAndForgedInventory",
				"TestBuildSeparatesAdoptionIntentFromCandidateAuthority",
				"TestBuildStackHintCannotChangeIntentTrustOrTasks",
				"TestPlanIdentityBindsIntentAndInventory",
				"TestPlanWireAdmissionIsDeterministicAndOwnerClosed",
			},
		},
		{"REQ-PROOFKIT-SPEC-029", "proofkit.spec-proof-core.adoption-plan-observational-stack"}: {
			witnessPath: "internal/command/adoptionplan/repository_classes_test.go",
			selectors:   []string{"TestPlanKeepsRepositoryClassesObservationalAndStackNeutral"},
		},
		{"REQ-PROOFKIT-SPEC-029", "proofkit.spec-proof-core.adoption-guidance-reference-closure"}: {
			witnessPath: "internal/command/nativeevidenceguidance/guidance_test.go",
			selectors:   []string{"TestGuidanceReferenceIsCompactAndOwnerBound"},
		},
		{"REQ-PROOFKIT-SPEC-030", "proofkit.spec-proof-core.adoption-plan-presentation-closure"}: {
			witnessPath: "internal/command/adoptionplan/adoptionplan_test.go",
			selectors: []string{
				"TestAdoptionPlanOutputAndTextBoundsAreExact",
				"TestTextProjectionPreservesJSONPlanSemantics",
			},
		},
		{"REQ-PROOFKIT-SPEC-027", "proofkit.spec-proof-core.adoption-front-door-whole-cli"}: {
			witnessPath: "internal/app/adoption_front_door_command_test.go",
			selectors:   []string{"TestAdoptionFrontDoorCLI"},
		},
		{"REQ-PROOFKIT-SPEC-018", "proofkit.spec-proof-core.command-route-contract-closure"}: {
			witnessPath: "internal/tools/commandcontractgen/main_test.go",
			selectors: []string{
				"TestCommandRoutesAreBoundedSafeAndUnambiguous",
				"TestRenderRejectsIncompleteAndStaleCommandContracts",
			},
		},
		{"REQ-PROOFKIT-SPEC-018", "proofkit.spec-proof-core.command-route-generated-adapter"}: {
			witnessPath: "internal/command/jsonreportcliadaptersource/json_report_cli_adapter_source_test.go",
			selectors:   []string{"TestGeneratedSourceAdmitsBoundedCanonicalCommandRoutes"},
		},
		{"REQ-PROOFKIT-SPEC-018", "proofkit.spec-proof-core.command-route-installed-contract"}: {
			witnessPath: "internal/tools/installedclicontract/contract_test.go",
			selectors: []string{
				"TestAdmitCommandRouteTokenBoundariesAreExact",
				"TestAdmitRequiresExactCommandRouteGrammarProjection",
			},
		},
		{"REQ-PROOFKIT-SPEC-018", "proofkit.spec-proof-core.command-route-kernel-owner"}: {
			witnessPath: "internal/kernel/commandroute/route_test.go",
			selectors: []string{
				"TestGrammarBoundariesAreExact",
				"TestOmittedRoutePolicyUsesStableCommandIdentity",
				"TestParseRequiresCanonicalSeparatorAndRoundTrip",
			},
		},
		{"REQ-PROOFKIT-SPEC-031", "proofkit.spec-proof-core.adoption-version-edge-closure"}: {
			witnessPath: "internal/app/adoption_front_door_version_edge_test.go",
			selectors: []string{
				"TestAdoptionFrontDoorVersionEdgeClosesInitRetirement",
				"TestAdoptionFrontDoorVersionEdgeRejectsDigestBoundInventoryContradiction",
				"TestRetiredInitRouteHasNoPublicDispatcher",
			},
		},
		{"REQ-PROOFKIT-SPEC-032", "proofkit.spec-proof-core.adoption-materialization-owner-closure"}: {
			witnessPath: "internal/command/adoptionmaterialization/adoptionmaterialization_test.go",
			selectors: []string{
				"TestApplyBlocksStaleMutationButAcceptsLostAcknowledgementRetry",
				"TestMaterializationLegacyPlanUsesHistoricalTargetPrefixes",
				"TestMaterializationNestedLegacyTransactionRemainsDescriptive",
				"TestMaterializationOutputAdmissionRejectsCrossOwnerMutants",
				"TestMaterializationRejectsCrossRecordDriftAndManifestMutation",
				"TestMaterializationWholeChainIsCanonicalAndOwnerClosed",
				"TestReceiptAdmissionRejectsOperationAttributionMutants",
			},
		},
		{"REQ-PROOFKIT-SPEC-032", "proofkit.spec-proof-core.adoption-materialization-reference-closure"}: {
			witnessPath: "internal/command/adoptionmaterialization/closure_test.go",
			selectors: []string{
				"TestInventoryReferencesMustResolveThroughBindingEdges",
				"TestManifestAdmissionEqualsProducerImage",
				"TestPathRoleLedgerRejectsWriteReferenceCollisions",
				"TestPathRoleLedgerUsesCurrentCanonicalClasses",
				"TestRequirementProjectionRequiresClaimLevelParity",
			},
		},
		{"REQ-PROOFKIT-SPEC-032", "proofkit.spec-proof-core.adoption-materialization-whole-cli"}: {
			witnessPath: "internal/app/adoption_materialization_command_test.go",
			selectors:   []string{"TestAdoptionMaterializationCLI"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-fault-recovery"}: {
			witnessPath: "internal/kernel/repositorytransaction/transaction_test.go",
			selectors: []string{
				"TestApplyAlreadySatisfiedRejectsConcurrentCooperativeWriter",
				"TestApplyFaultAfterFirstPublishRestoresExactBeforeState",
				"TestApplyRejectsConcurrentCooperativeWriter",
				"TestProcessInterruptionAtEveryMutationBoundaryIsRecoverable",
				"TestRecoverDoesNotInventIdentityForPartialPreparingJournal",
				"TestTransactionLockIsInterprocess",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-output-relations"}: {
			witnessPath: "internal/kernel/repositorytransaction/output_admission_test.go",
			selectors:   []string{"TestPlanAndResultOutputAdmissionRejectSemanticMutants"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-preparation-publication"}: {
			witnessPath: "internal/kernel/repositorytransaction/preparation_test.go",
			selectors: []string{
				"TestPreparationAttemptsNeverReuseResidue",
				"TestPreparationCancellationAfterRenameRetainsEvidence",
				"TestPreparationErrorsPreserveEvidence",
				"TestPreparationLockExcludesPlanningAtEachBoundary",
				"TestPreparationParentSyncErrorsRetainPublishedIdentity",
				"TestPreparationProcessDeath",
				"TestPreparationRejectsExistingActive",
				"TestPreparationRetainedResidueIsNotReusedByNextApply",
				"TestPreparationRetentionDoesNotChangeOtherWriterCleanup",
				"TestPreparationRevalidatesBeforePromotion",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-native-construction"}: {
			witnessPath: "internal/kernel/repositorytransaction/construction_test.go",
			selectors: []string{
				"TestPlanConstructionRejectsPublicFieldTransplant",
				"TestPlanConstructionRetainsIndependentExecutionChecks",
				"TestPlanConstructionSurvivesOnlyNativeCopies",
				"TestRecoveryDoesNotRequirePublicPlanConstruction",
			},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-cleanup-state-matrix"}: {
			witnessPath: "internal/kernel/repositorytransaction/state_machine_test.go",
			selectors:   []string{"TestCleanupDurabilityFailureDoesNotClaimRecoverableState"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-filesystem-portable-path-identity"}: {
			witnessPath: "internal/kernel/repositorytransaction/plan_test.go",
			selectors:   []string{"TestBuildPlanRejectsFilesystemPortableAliases"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-portable-path-identity"}: {
			witnessPath: "internal/kernel/pathidentity/pathidentity_test.go",
			selectors:   []string{"TestPortableEquivalenceAndContainment"},
		},
		{"REQ-PROOFKIT-SPEC-033", "proofkit.spec-proof-core.repository-transaction-terminal-state"}: {
			witnessPath: "internal/kernel/repositorytransaction/invariant_test.go",
			selectors: []string{
				"TestAppliedTerminalReceiptReplaysCompleteResult",
				"TestApplyExecutesFrozenPlan",
				"TestCommittedRecoveryRejectsRollback",
				"TestMalformedRecoveryActionBlocksMutation",
				"TestPreparingFailureCannotClaimRollbackAfterTargetDivergence",
				"TestPreparingRecoveryRejectsResumeBeforeActionSelection",
				"TestPreparingRollbackAtomicallyReplacesPreviousTerminalReceipt",
				"TestReadyReplacementRetiresPreviousReceiptAndPreservesCompleteResult",
				"TestRecoveryActionAndTerminalReceiptAreStable",
				"TestRecoveryActionIsDurableBeforeDirectionalMutation",
				"TestUnknownRecoveryStateDoesNotAdoptExpectedIdentity",
			},
		},
		{"REQ-PROOFKIT-SPEC-034", "proofkit.spec-proof-core.adoption-materialization-version-edge"}: {
			witnessPath: "internal/app/adoption_materialization_version_edge_test.go",
			selectors: []string{
				"TestAdoptionMaterializationVersionEdgeClosesPublicCommands",
				"TestAdoptionMaterializationVersionEdgePreservesFrozenPredecessor",
				"TestAdoptionMaterializationVersionEdgeRejectsCoordinatedChangeRecordDrift",
			},
		},
		{"REQ-PROOFKIT-SPEC-035", "proofkit.spec-proof-core.project-navigation-version-edge"}: {
			witnessPath: "internal/app/project_navigation_version_edge_test.go",
			selectors: []string{
				"TestProjectNavigationVersionEdgeClosesPublicRoutes",
				"TestProjectNavigationVersionEdgePreservesFrozenPredecessor",
				"TestProjectNavigationVersionEdgeRejectsCoordinatedChangeRecordDrift",
			},
		},
		{"REQ-PROOFKIT-SPEC-035", "proofkit.spec-proof-core.project-navigation-public-abi-diff"}: {
			witnessPath: "internal/app/project_navigation_abi_closure_test.go",
			selectors:   []string{"TestProjectNavigationVersionEdgeClosesCompletePublicABIDiff"},
		},
		{"REQ-PROOFKIT-SPEC-035", "proofkit.spec-proof-core.project-navigation-public-abi-diff-mutations"}: {
			witnessPath: "internal/app/project_navigation_abi_mutation_test.go",
			selectors:   []string{"TestProjectNavigationVersionEdgeRejectsUndeclaredPublicABIDrift"},
		},
		{"REQ-PROOFKIT-RETIRE-006", "proofkit.consumer-infra-retirement.migration-parity-admission"}: {
			witnessPath: "internal/command/migrationparityadmission/migrationparityadmission_test.go",
			selectors:   []string{"TestBuildProjectsEveryCallerDeclaredStatusAndSummaryField"},
		},
	}
}
