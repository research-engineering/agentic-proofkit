package requirementcoverageview

import (
	"fmt"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/browserdoc"
	"github.com/research-engineering/agentic-proofkit/internal/kernel/markdownfmt"
	"sort"
	"strings"
)

func markdown(view map[string]any) string {
	lines := []string{
		"# Requirement Coverage View: " + markdownfmt.Text(stringValue(view["viewInputId"])),
		"",
		"Authority: " + markdownfmt.Text(stringValue(view["authority"])),
		"State: " + markdownfmt.Text(stringValue(view["state"])),
		"Completeness: " + markdownfmt.Text(stringValue(view["completenessDeclaration"])),
		fmt.Sprintf("Requirements: %d", intValue(view["requirementCoverageCount"])),
		fmt.Sprintf("Owner invariants: %d", intValue(view["ownerInvariantCoverageCount"])),
		fmt.Sprintf("Commands: %d", intValue(view["commandCoverageCount"])),
		fmt.Sprintf("Failures: %d", intValue(view["failureCount"])),
		fmt.Sprintf("Warnings: %d", intValue(view["warningCount"])),
		"",
		"## Requirements",
		"",
	}
	for _, raw := range anyArray(view["requirementCoverage"]) {
		requirement := raw.(map[string]any)
		lines = append(lines,
			"### "+markdownfmt.Text(stringValue(requirement["requirementId"])),
			"",
			markdownfmt.Text(stringValue(requirement["invariant"])),
			"",
		)
		for _, premise := range stringArray(requirement["sharedPremises"]) {
			lines = append(lines, "- Shared premise: "+markdownfmt.Text(premise))
		}
		lines = append(lines,
			"- Owner: "+markdownfmt.Text(stringValue(requirement["ownerId"])),
			"- Coverage: "+markdownfmt.Text(stringValue(requirement["coverageState"])),
			"- Evidence class: "+markdownfmt.Text(stringValue(requirement["evidenceClass"])),
		)
		if state, present := requirement["proofState"]; present {
			lines = append(lines, "- Proof state: "+markdownfmt.Text(coverageLabel(state)))
		}
		lines = append(lines,
			"- Tests: "+markdownfmt.CodeListOrNone(stringArray(requirement["testIds"])),
			"- Commands: "+markdownfmt.CodeListOrNone(stringArray(requirement["commandIds"])),
		)
		if routes, compact := requirement["declaredWitnessRoutes"]; compact {
			lines = append(lines, "- Declared witness routes: "+declaredWitnessRoutesMarkdown(anyArray(routes)))
		} else {
			lines = append(lines,
				"- Witnesses: "+markdownfmt.CodeListOrNone(stringArray(requirement["witnessRefs"])),
			)
		}
		lines = append(lines,
			"- Source-local non-claim refs: "+markdownfmt.CodeListOrNone(stringArray(requirement["nonClaimRefs"])),
			"- External non-claim refs: "+markdownfmt.CodeListOrNone(stringArray(requirement["externalNonClaimRefs"])),
			"",
			"Non-claims:", "",
		)
		for _, claim := range stringArray(requirement["nonClaims"]) {
			lines = append(lines, "- "+markdownfmt.Text(claim))
		}
		lines = append(lines, "")
	}
	lines = append(lines, "## Owner Invariants", "")
	for _, raw := range anyArray(view["ownerInvariantCoverage"]) {
		invariant := raw.(map[string]any)
		lines = append(lines,
			"### "+markdownfmt.Text(stringValue(invariant["ownerInvariantId"])),
			"",
			markdownfmt.Text(stringValue(invariant["summary"])),
			"",
			"- Owner: "+markdownfmt.Text(stringValue(invariant["ownerId"])),
			"- Coverage: "+markdownfmt.Text(stringValue(invariant["coverageState"])),
			"- Evidence class: "+markdownfmt.Text(stringValue(invariant["evidenceClass"])),
			"- Tests: "+markdownfmt.CodeListOrNone(stringArray(invariant["testIds"])),
			"- Source: "+markdownfmt.CodeSpan(stringValue(invariant["sourcePath"])),
			"",
		)
	}
	lines = append(lines, "## Command Coverage", "")
	for _, raw := range anyArray(view["commandCoverage"]) {
		command := raw.(map[string]any)
		lines = append(lines,
			"- "+markdownfmt.CodeSpan(stringValue(command["commandId"]))+": "+markdownfmt.Text(stringValue(command["coverageState"]))+"; tests: "+markdownfmt.CodeListOrNone(stringArray(command["testIds"])),
		)
	}
	lines = append(lines, "", "## Dead Zones", "")
	for _, raw := range anyArray(view["deadZones"]) {
		zone := raw.(map[string]any)
		lines = append(lines,
			"- "+markdownfmt.Text(stringValue(zone["deadZoneKind"]))+": "+markdownfmt.CodeSpan(stringValue(zone["path"]))+" owned by "+markdownfmt.Text(stringValue(zone["ownerId"])),
		)
	}
	lines = append(lines, "", "## Failures", "")
	for _, failure := range stringArray(view["failures"]) {
		lines = append(lines, "- "+markdownfmt.Text(failure))
	}
	lines = append(lines, "", "## Warnings", "")
	for _, warning := range stringArray(view["warnings"]) {
		lines = append(lines, "- "+markdownfmt.Text(warning))
	}
	lines = append(lines, "", "## Source-Local Non-Claim Definitions", "")
	for _, raw := range anyArray(view["nonClaimDefinitions"]) {
		definition := raw.(map[string]any)
		lines = append(lines, "- "+markdownfmt.CodeSpan(stringValue(definition["nonClaimId"]))+": "+markdownfmt.Text(stringValue(definition["statement"])))
	}
	lines = append(lines, "", "## View Non-Claims", "")
	for _, claim := range stringArray(view["nonClaims"]) {
		lines = append(lines, "- "+markdownfmt.Text(claim))
	}
	lines = append(lines, "")
	return strings.Join(lines, "\n")
}

// An explicit empty class or state has no declared label. The display value
// is outside both closed vocabularies and keeps "" reserved for the All filter.
func coverageLabel(raw any) string {
	if label := stringValue(raw); label != "" {
		return label
	}
	return "Unspecified"
}

func html(view map[string]any) string {
	requirements := anyArray(view["requirementCoverage"])
	cards := make([]browserdoc.Card, 0, len(requirements))
	rows := make([]browserdoc.Row, 0, len(requirements))
	owners := []string{}
	states := []string{}
	classes := []string{}
	for _, raw := range requirements {
		requirement := raw.(map[string]any)
		owner := stringValue(requirement["ownerId"])
		state := stringValue(requirement["coverageState"])
		class := coverageLabel(requirement["evidenceClass"])
		owners = append(owners, owner)
		states = append(states, state)
		classes = append(classes, class)
		filters := []browserdoc.FilterValue{{Key: "owner", Values: []string{owner}}, {Key: "coverage-state", Values: []string{state}}, {Key: "evidence-class", Values: []string{class}}}
		searchTerms := []string{
			stringValue(requirement["requirementId"]),
			stringValue(requirement["invariant"]),
			owner,
			state,
			class,
		}
		for _, key := range []string{"testIds", "commandIds", "witnessRefs", "sharedPremises", "nonClaimRefs", "externalNonClaimRefs"} {
			searchTerms = append(searchTerms, stringArray(requirement[key])...)
		}
		search := browserdoc.SearchText(searchTerms)
		cards = append(cards, browserdoc.Card{
			ID:           stringValue(requirement["requirementId"]),
			Title:        stringValue(requirement["invariant"]),
			GroupID:      "owner:" + owner,
			GroupLabel:   "Owner: " + owner,
			Body:         requirementBody(requirement),
			SearchText:   search,
			FilterValues: filters,
		})
		rows = append(rows, browserdoc.Row{
			ID: stringValue(requirement["requirementId"]),
			Cells: []browserdoc.Cell{
				browserdoc.TableCell("requirement", stringValue(requirement["requirementId"]), true),
				browserdoc.TableCell("owner", owner, false),
				browserdoc.TableCell("coverage", state, false),
				browserdoc.TableCell("evidenceClass", class, false),
				{Key: "tests", Value: browserdoc.ListOrNone(stringArray(requirement["testIds"]), true)},
				{Key: "commands", Value: browserdoc.ListOrNone(stringArray(requirement["commandIds"]), true)},
			},
			SearchText:   search,
			FilterValues: filters,
		})
	}
	definitions := []browserdoc.DefinitionItem{}
	for _, raw := range anyArray(view["nonClaimDefinitions"]) {
		definition := raw.(map[string]any)
		definitions = append(definitions, browserdoc.Definition(stringValue(definition["nonClaimId"]), browserdoc.Text(stringValue(definition["statement"]))))
	}
	return browserdoc.HTML(browserdoc.Document{
		Title:     "Requirement Coverage View: " + stringValue(view["viewInputId"]),
		Authority: stringValue(view["authority"]),
		SummaryItems: append([]browserdoc.SummaryItem{
			{Label: "Coverage report state", Value: browserdoc.Status(stringValue(view["state"]))},
			browserdoc.Summary("Caller-declared completeness scope", stringValue(view["completenessDeclaration"]), false),
			browserdoc.Summary("Requirements", fmt.Sprint(intValue(view["requirementCoverageCount"])), false),
			browserdoc.Summary("Owner invariants", fmt.Sprint(intValue(view["ownerInvariantCoverageCount"])), false),
			browserdoc.Summary("Commands", fmt.Sprint(intValue(view["commandCoverageCount"])), false),
			browserdoc.Summary("Failures", fmt.Sprint(intValue(view["failureCount"])), false),
			browserdoc.Summary("Warnings", fmt.Sprint(intValue(view["warningCount"])), false),
			{Label: "Source-local definitions", Value: browserdoc.Details("Non-claim definitions", browserdoc.DefinitionList(definitions...))},
		}, reportDiagnostics(view)...),
		HierarchySections: []browserdoc.HierarchySection{
			{Title: "Owners", Items: ownerHierarchy(requirements)},
			{Title: "Owner invariants", Items: ownerInvariantHierarchy(anyArray(view["ownerInvariantCoverage"]))},
			{Title: "Command coverage", Items: commandHierarchy(anyArray(view["commandCoverage"]))},
			{Title: "Dead zones", Items: deadZoneHierarchy(anyArray(view["deadZones"]))},
		},
		Filters: []browserdoc.Filter{
			browserdoc.NewFilter("owner", "Owner", owners),
			browserdoc.NewFilter("coverage-state", "Coverage", states),
			browserdoc.NewFilter("evidence-class", "Evidence class", classes),
		},
		Cards: cards,
		Table: &browserdoc.Table{
			Columns: []browserdoc.Column{
				{Key: "requirement", Label: "Requirement", RecordID: true},
				{Key: "owner", Label: "Owner"},
				{Key: "coverage", Label: "Coverage"},
				{Key: "evidenceClass", Label: "Evidence"},
				{Key: "tests", Label: "Tests"},
				{Key: "commands", Label: "Commands"},
			},
			Rows: rows,
		},
		NonClaims: stringArray(view["nonClaims"]),
	})
}

func reportDiagnostics(view map[string]any) []browserdoc.SummaryItem {
	var items []browserdoc.SummaryItem
	for _, field := range []struct{ key, label string }{{"failures", "Failure details"}, {"warnings", "Warning details"}} {
		if diagnostics := stringArray(view[field.key]); len(diagnostics) > 0 {
			items = append(items, browserdoc.SummaryItem{
				Label: field.label,
				Value: browserdoc.Details("Report "+field.key, browserdoc.ListOrNone(diagnostics, true)),
			})
		}
	}
	return items
}

func requirementBody(requirement map[string]any) browserdoc.Fragment {
	definitions := []browserdoc.DefinitionItem{
		browserdoc.Definition("Shared premises", browserdoc.ListOrNone(stringArray(requirement["sharedPremises"]), false)),
		browserdoc.Definition("Owner", browserdoc.Text(stringValue(requirement["ownerId"]))),
		browserdoc.Definition("Coverage state", browserdoc.Text(stringValue(requirement["coverageState"]))),
		browserdoc.Definition("Evidence class", browserdoc.Text(coverageLabel(requirement["evidenceClass"]))),
	}
	if state, present := requirement["proofState"]; present {
		definitions = append(definitions, browserdoc.Definition("Proof state", browserdoc.Text(coverageLabel(state))))
	}
	definitions = append(definitions,
		browserdoc.Definition("Tests", browserdoc.ListOrNone(stringArray(requirement["testIds"]), true)),
		browserdoc.Definition("Commands", browserdoc.ListOrNone(stringArray(requirement["commandIds"]), true)),
	)
	if routes, compact := requirement["declaredWitnessRoutes"]; compact {
		definitions = append(definitions, browserdoc.Definition("Declared witness routes", declaredWitnessRoutesHTML(anyArray(routes))))
	} else {
		definitions = append(definitions,
			browserdoc.Definition("Witness refs", browserdoc.ListOrNone(stringArray(requirement["witnessRefs"]), true)),
		)
	}
	return browserdoc.Concat(
		browserdoc.DefinitionList(definitions...),
		browserdoc.Details("Test evidence, scenarios, failures, and non-claims",
			browserdoc.Heading(3, "Test evidence"),
			testsHTML(anyArray(requirement["tests"])),
			browserdoc.Heading(3, "Scenarios"),
			scenariosHTML(anyArray(requirement["scenarios"])),
			browserdoc.Heading(3, "Failures"),
			browserdoc.ListOrNone(stringArray(requirement["failures"]), false),
			browserdoc.Heading(3, "Non-claims"),
			browserdoc.ListOrNone(stringArray(requirement["nonClaims"]), false),
			browserdoc.Heading(3, "Source-local non-claim refs"),
			browserdoc.ListOrNone(stringArray(requirement["nonClaimRefs"]), true),
			browserdoc.Heading(3, "External non-claim refs"),
			browserdoc.ListOrNone(stringArray(requirement["externalNonClaimRefs"]), true),
		),
	)
}
func testsHTML(tests []any) browserdoc.Fragment {
	if len(tests) == 0 {
		return browserdoc.Text("none")
	}
	parts := []browserdoc.Fragment{}
	for _, raw := range tests {
		item := raw.(map[string]any)
		fields := []browserdoc.DefinitionItem{
			browserdoc.Definition("Evidence class", browserdoc.Text(stringValue(item["evidenceClass"]))),
			browserdoc.Definition("Selector", browserdoc.Code(stringValue(item["selector"]))),
			browserdoc.Definition("Source path", browserdoc.Code(stringValue(item["sourcePath"]))),
			browserdoc.Definition("Oracle", browserdoc.Text(stringValue(item["oracleSummary"]))),
			browserdoc.Definition("Falsifier", browserdoc.Text(stringValue(item["wrongImplementationClassId"]))),
			browserdoc.Definition("Quality findings", browserdoc.ListOrNone(qualityFindingLabels(anyArray(item["qualityFindings"])), true)),
			browserdoc.Definition("Commands", browserdoc.ListOrNone(stringArray(item["commandRefs"]), true)),
			browserdoc.Definition("Witnesses", browserdoc.ListOrNone(stringArray(item["witnessRefs"]), true)),
		}
		if limits := stringArray(item["nonClaims"]); len(limits) > 0 {
			fields = append(fields, browserdoc.Definition("Test non-claims", browserdoc.ListOrNone(limits, false)))
		}
		parts = append(parts, browserdoc.Section(stringValue(item["testId"]), browserdoc.DefinitionList(fields...)))
	}
	return browserdoc.Concat(parts...)
}
func qualityFindingLabels(findings []any) []string {
	labels := make([]string, 0, len(findings))
	for _, raw := range findings {
		finding := raw.(map[string]any)
		labels = append(labels, stringValue(finding["class"])+":"+stringValue(finding["findingId"]))
	}
	sort.Strings(labels)
	return labels
}
func scenariosHTML(scenarios []any) browserdoc.Fragment {
	if len(scenarios) == 0 {
		return browserdoc.Text("none")
	}
	parts := []browserdoc.Fragment{}
	for _, raw := range scenarios {
		item := raw.(map[string]any)
		if routes, compact := item["declaredWitnessRoutes"]; compact {
			parts = append(parts, browserdoc.Section(stringValue(item["scenarioId"]), browserdoc.DefinitionList(
				browserdoc.Definition("Declared witness routes", declaredWitnessRoutesHTML(anyArray(routes))),
				browserdoc.Definition("Verify commands", browserdoc.ListOrNone(stringArray(item["verifyCommands"]), true)),
				browserdoc.Definition("Environments", browserdoc.ListOrNone(stringArray(item["environmentClasses"]), false)),
			)))
			continue
		}
		parts = append(parts, browserdoc.Section(stringValue(item["scenarioId"]), browserdoc.DefinitionList(
			browserdoc.Definition("Witness", browserdoc.Text(stringValue(item["witnessId"]))),
			browserdoc.Definition("Witness kind", browserdoc.Text(stringValue(item["witnessKind"]))),
			browserdoc.Definition("Witness path", browserdoc.Code(stringValue(item["witnessPath"]))),
			browserdoc.Definition("Commands", browserdoc.ListOrNone(stringArray(item["commandIds"]), true)),
			browserdoc.Definition("Environments", browserdoc.ListOrNone(stringArray(item["environmentClasses"]), false)),
		)))
	}
	return browserdoc.Concat(parts...)
}

// Compact rows carry declared witness routes instead of the structured
// witness fields; render each route's role and selector in route order.
func declaredWitnessRoutesMarkdown(routes []any) string {
	if len(routes) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(routes))
	for _, raw := range routes {
		route := raw.(map[string]any)
		parts = append(parts, markdownfmt.Text(stringValue(route["role"]))+" "+markdownfmt.CodeSpan(stringValue(route["selector"])))
	}
	return strings.Join(parts, ", ")
}
func declaredWitnessRoutesHTML(routes []any) browserdoc.Fragment {
	if len(routes) == 0 {
		return browserdoc.Text("none")
	}
	items := make([]browserdoc.DefinitionItem, 0, len(routes))
	for _, raw := range routes {
		route := raw.(map[string]any)
		items = append(items, browserdoc.Definition(stringValue(route["role"]), browserdoc.Code(stringValue(route["selector"]))))
	}
	return browserdoc.DefinitionList(items...)
}
func ownerHierarchy(requirements []any) []browserdoc.HierarchyItem {
	counts := map[string]int{}
	for _, raw := range requirements {
		counts[stringValue(raw.(map[string]any)["ownerId"])]++
	}
	return hierarchyFromCounts(counts, "owner:")
}
func ownerInvariantHierarchy(invariants []any) []browserdoc.HierarchyItem {
	items := make([]browserdoc.HierarchyItem, 0, len(invariants))
	for _, raw := range invariants {
		invariant := raw.(map[string]any)
		items = append(items, browserdoc.HierarchyItem{
			Label:  stringValue(invariant["ownerInvariantId"]),
			Detail: stringValue(invariant["coverageState"]),
		})
	}
	sort.Slice(items, func(left, right int) bool { return items[left].Label < items[right].Label })
	return items
}
func commandHierarchy(commands []any) []browserdoc.HierarchyItem {
	items := make([]browserdoc.HierarchyItem, 0, len(commands))
	for _, raw := range commands {
		command := raw.(map[string]any)
		items = append(items, browserdoc.HierarchyItem{
			Label:  stringValue(command["commandId"]),
			Detail: stringValue(command["coverageState"]),
		})
	}
	sort.Slice(items, func(left, right int) bool { return items[left].Label < items[right].Label })
	return items
}
func deadZoneHierarchy(zones []any) []browserdoc.HierarchyItem {
	items := make([]browserdoc.HierarchyItem, 0, len(zones))
	for _, raw := range zones {
		zone := raw.(map[string]any)
		items = append(items, browserdoc.HierarchyItem{
			Label:  stringValue(zone["path"]),
			Detail: stringValue(zone["deadZoneKind"]),
		})
	}
	sort.Slice(items, func(left, right int) bool { return items[left].Label < items[right].Label })
	return items
}
func hierarchyFromCounts(counts map[string]int, anchorPrefix string) []browserdoc.HierarchyItem {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	items := make([]browserdoc.HierarchyItem, 0, len(keys))
	for _, key := range keys {
		items = append(items, browserdoc.HierarchyItem{
			Detail: fmt.Sprintf("%d requirement(s)", counts[key]),
			Href:   "#" + browserdoc.FragmentID(anchorPrefix+key),
			Label:  key,
		})
	}
	return items
}
