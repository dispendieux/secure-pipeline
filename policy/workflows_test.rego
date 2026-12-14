package workflows

import rego.v1

good := {
	"on": {"push": {}},
	"permissions": {},
	"jobs": {"a": {"steps": [
		{"uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"},
		{"uses": "./local-action"},
		{"run": "echo ok"},
	]}},
}

test_good_workflow_passes if count(deny) == 0 with input as good

test_tag_is_denied if {
	some msg in deny with input as object.union(good, {"jobs": {"a": {"steps": [{"uses": "actions/checkout@v4"}]}}})
	contains(msg, "non épinglée")
}

test_short_sha_is_denied if {
	count(deny) == 1 with input as object.union(good, {"jobs": {"a": {"steps": [{"uses": "actions/checkout@3d3c42e"}]}}})
}

test_missing_permissions_is_denied if {
	count(deny) == 1 with input as object.remove(good, ["permissions"])
}

test_pull_request_target_map if {
	some msg in deny with input as object.union(good, {"on": {"pull_request_target": {}}})
	contains(msg, "pull_request_target")
}

test_pull_request_target_list if {
	some msg in deny with input as object.union(good, {"on": ["push", "pull_request_target"]})
	contains(msg, "pull_request_target")
}

test_compromised_trivy_in_run if {
	some msg in deny with input as object.union(good, {"jobs": {"a": {"steps": [{"run": "install trivy v0.69.4"}]}}})
	contains(msg, "compromise")
}

test_safe_trivy_in_run if {
	count(deny) == 0 with input as object.union(good, {"jobs": {"a": {"steps": [{"run": "install trivy v0.77.0"}]}}})
}

test_reusable_workflow_must_be_pinned if {
	count(deny) == 1 with input as object.union(good, {"jobs": {"b": {"uses": "org/repo/.github/workflows/x.yml@main"}}})
}
