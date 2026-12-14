package docker

import rego.v1

i(cmd, val) := {"Cmd": cmd, "Value": [val]}

test_pinned_non_root_passes if {
	count(deny) == 0 with input as [i("from", "node:22@sha256:abc"), i("user", "node")]
}

test_latest_is_denied if {
	some msg in deny with input as [i("from", "node:latest"), i("user", "node")]
	contains(msg, "latest")
}

test_untagged_is_denied if {
	some msg in deny with input as [i("from", "node"), i("user", "node")]
	contains(msg, "sans tag")
}

test_no_user_is_denied if {
	some msg in deny with input as [i("from", "node:22@sha256:abc")]
	contains(msg, "root")
}

test_last_user_root_is_denied if {
	some msg in deny with input as [i("from", "node:22@sha256:abc"), i("user", "node"), i("user", "root")]
	contains(msg, "root")
}

test_add_url_is_denied if {
	some msg in deny with input as [i("from", "scratch"), i("add", "https://x.y/z"), i("user", "1000")]
	contains(msg, "ADD")
}

test_tag_only_warns if {
	count(warn) == 1 with input as [i("from", "node:22-alpine"), i("user", "node")]
}
