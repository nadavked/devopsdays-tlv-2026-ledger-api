package lab.gate

import rego.v1

# --- shared fixtures ---

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "ci",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "ci",
	"predicate": {"failed": 0, "passed": 10},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "ci",
	"predicate": {"critical": 0, "high": 2},
}

base_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

base_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan],
}

# --- Rule 1: no build-identity ---

test_deny_no_build_identity if {
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
	"no verified build-identity evidence" in result
}

test_allow_with_build_identity if {
	allow with input as base_dev
}

# --- Rule 2: signature not verified ---

test_deny_signature_not_verified if {
	bad := object.union(good_build_identity, {"predicate": {"signatureVerified": false, "tree": "abc123"}})
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [bad, good_unit_test],
	}
	"build-identity signature not verified" in result
}

test_allow_signature_verified if {
	allow with input as base_dev
}

# --- Rule 3: wrong tree ---

test_deny_wrong_tree if {
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "different",
		"evidence": [good_build_identity, good_unit_test],
	}
	"build-identity belongs to different content" in result
}

test_allow_matching_tree if {
	allow with input as base_dev
}

# --- Rule 4: no unit-test ---

test_deny_no_unit_test if {
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
	"no verified unit-test evidence" in result
}

test_allow_with_unit_test if {
	allow with input as base_dev
}

# --- Rule 4: unit-test failures ---

test_deny_unit_test_failures if {
	failing := object.union(good_unit_test, {"predicate": {"failed": 2, "passed": 8}})
	result := deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, failing],
	}
	"unit-test has failures" in result
}

test_allow_unit_test_no_failures if {
	allow with input as base_dev
}

# --- Rule 5: STAGING requires security-scan ---

test_deny_staging_no_security_scan if {
	result := deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	"no verified security-scan evidence" in result
}

test_allow_staging_with_security_scan if {
	allow with input as base_staging
}

# --- Rule 5: STAGING critical findings ---

test_deny_staging_critical_findings if {
	critical_scan := object.union(good_security_scan, {"predicate": {"critical": 1, "high": 0}})
	result := deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, critical_scan],
	}
	"security-scan has critical findings" in result
}

test_allow_staging_no_critical_findings if {
	allow with input as base_staging
}

# --- DEV does not require security-scan ---

test_allow_dev_without_security_scan if {
	allow with input as base_dev
}

# --- Rule 6: PROD requires release-approval ---

good_release_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "ci",
	"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345", "tree": "abc123"},
}

base_prod := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval],
}

test_deny_prod_no_release_approval if {
	result := deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
	"no verified release-approval evidence" in result
}

test_allow_prod_with_release_approval if {
	allow with input as base_prod
}

test_deny_prod_wrong_role if {
	dev_approval := object.union(good_release_approval, {"predicate": {"approver": "Dave Dev", "role": "Developer", "ticket": "CHG0012345", "tree": "abc123"}})
	result := deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, dev_approval],
	}
	count([r | some r in result; startswith(r, "no release-approval by a Release Manager")]) == 1
}

test_allow_prod_wrong_role_plus_correct_role if {
	dev_approval := object.union(good_release_approval, {"predicate": {"approver": "Dave Dev", "role": "Developer", "ticket": "CHG0012345", "tree": "abc123"}})
	allow with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, dev_approval, good_release_approval],
	}
}

