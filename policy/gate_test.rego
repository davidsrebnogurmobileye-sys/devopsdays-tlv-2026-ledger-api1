package lab.gate

import rego.v1

# Shared helpers
good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "alice",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "alice",
	"predicate": {"failed": 0, "passed": 10},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "alice",
	"predicate": {"critical": 0, "high": 2},
}

base_dev_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

base_staging_input := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan],
}

# Rule 1: no verified build-identity
test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

test_allow_with_build_identity if {
	not deny["no verified build-identity evidence"] with input as base_dev_input
}

# Rule 2: signature not verified
test_deny_signature_not_verified if {
	deny["build-identity signature not verified"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "alice",
			"predicate": {"signatureVerified": false, "tree": "abc123"},
		}, good_unit_test],
	}
}

test_allow_signature_verified if {
	not deny["build-identity signature not verified"] with input as base_dev_input
}

# Rule 3: wrong tree
test_deny_wrong_tree if {
	deny["build-identity belongs to different content"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "alice",
			"predicate": {"signatureVerified": true, "tree": "different"},
		}, good_unit_test],
	}
}

test_allow_correct_tree if {
	not deny["build-identity belongs to different content"] with input as base_dev_input
}

# Rule 4a: no verified unit-test
test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
}

test_allow_with_unit_test if {
	not deny["no verified unit-test evidence"] with input as base_dev_input
}

# Rule 4b: test failures
test_deny_test_failures if {
	deny["unit-test evidence reports test failures"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, {
			"kind": "unit-test",
			"verified": true,
			"signer": "alice",
			"predicate": {"failed": 2, "passed": 8},
		}],
	}
}

test_allow_no_test_failures if {
	not deny["unit-test evidence reports test failures"] with input as base_dev_input
}

# Rule 5a: STAGING - no security-scan
test_deny_staging_no_scan if {
	deny["no verified security-scan evidence (required for STAGING)"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

test_allow_staging_with_scan if {
	not deny["no verified security-scan evidence (required for STAGING)"] with input as base_staging_input
}

test_dev_no_scan_allowed if {
	not deny["no verified security-scan evidence (required for STAGING)"] with input as base_dev_input
}

# Rule 5b: critical vulnerabilities
test_deny_staging_critical if {
	deny["security-scan evidence reports critical vulnerabilities"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, {
			"kind": "security-scan",
			"verified": true,
			"signer": "alice",
			"predicate": {"critical": 1, "high": 0},
		}],
	}
}

test_allow_staging_no_critical if {
	not deny["security-scan evidence reports critical vulnerabilities"] with input as base_staging_input
}

# allow/deny integration
test_allow_dev_full if {
	allow with input as base_dev_input
}

test_allow_staging_full if {
	allow with input as base_staging_input
}

test_deny_all_missing if {
	count(deny) > 0 with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [],
	}
}
