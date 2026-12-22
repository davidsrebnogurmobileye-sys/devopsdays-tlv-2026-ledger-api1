package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

# Rule 1: no verified build-identity
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# Rule 2: build-identity signature not verified
deny contains "build-identity signature not verified" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified == false
}

# Rule 3: build-identity belongs to different content
deny contains "build-identity belongs to different content" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# Rule 4a: no verified unit-test
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

# Rule 4b: unit tests have failures
deny contains "unit-test evidence reports test failures" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# Rule 5a: STAGING - no verified security-scan
deny contains "no verified security-scan evidence (required for STAGING)" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

# Rule 5b: STAGING - critical vulnerabilities found
deny contains "security-scan evidence reports critical vulnerabilities" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# Rule 6: PROD - no release-approval evidence
required_role := "Release Manager"

deny contains "no verified release-approval evidence" if {
	input.stage == "PROD"
	count(ev("release-approval")) == 0
}

# Rule 7: PROD - no approval by Release Manager
deny contains msg if {
	input.stage == "PROD"
	count(ev("release-approval")) > 0
	count([a | some a in ev("release-approval"); a.predicate.role == required_role]) == 0
	msg := sprintf("no release-approval by a Release Manager (found roles: %v)", [[a.predicate.role | some a in ev("release-approval")]])
}
