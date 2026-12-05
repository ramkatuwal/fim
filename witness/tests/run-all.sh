#!/usr/bin/env bash
set -uo pipefail
cd /opt/FIM
TESTS=${WITNESS_TESTS:-test_basic test_backup test_crash test_e2e test_crl_integrated test_cms_receipt test_cp5_b_bindings test_cp5_c test_process_integration test_process_crash test_external_kill test_recovery_two_principal test_revocation test_package_lifecycle test_independent_checkpoint test_verifier_controls test_independent_review_002 test_r07_profile_authorization test_r08_canonical_json test_r09_tls_revocation_binding}
failed=0
for t in $TESTS; do
  echo "===== $t ====="
  if python3 -u "witness/tests/$t.py" 2>&1; then
    echo "exit=0"
  else
    rc=$?
    echo "exit=$rc"
    failed=1
  fi
done
echo "===== compile ====="
if python3 -m py_compile scripts/release/witness-aware-verifier.py $(find witness -name '*.py' ! -name '*.pyc') 2>&1; then
  echo COMPILE_OK
else
  failed=1
fi
echo "AGGREGATE_EXIT=$failed"
exit $failed
