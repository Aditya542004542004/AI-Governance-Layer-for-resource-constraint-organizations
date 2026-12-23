/**
 * test/run-tests.js
 * 
 * Central Test Suite Runner.
 * Executes regex detector unit tests and fixed policy floor immutability tests.
 */

const assert = require('assert');
const { runRegexChecks } = require('../detectors/regex.js');
const { calculateRiskScore } = require('../engine/risk-score.js');
const { evaluatePolicy } = require('../engine/policy.js');
const { runAllRegexTests } = require('./test-regex.js');
const { testFixedFloorBypassProtection } = require('./test-policy-floor.js');
const { runAllFileGovernanceTests } = require('./test-file-governance.js');
const { testEmbeddedSecretSignalPreservation } = require('./test-signal-dilution.js');
const { runAllBidirectionalTests } = require('./test-bidirectional.js');
const { runStoragePrivacyTests } = require('./test-storage-privacy.js');
const { runInterceptionBypassTests } = require('./test-interception-bypasses.js');

function testNationalIdBoundaryRegression() {
  console.log('\n--- Running National ID Greedy-Slicing Boundary Regression Tests ---');

  // 1. Invalid Luhn 16-Digit Reference Number (Negative Check: must NOT trigger national_id or credit_card)
  const invalid16Prompt = 'The transaction reference number is 1111 2222 3333 4445.';
  const invalid16Matches = runRegexChecks(invalid16Prompt);
  const invalid16Risk = calculateRiskScore({ regexMatches: invalid16Matches, destinationDomain: 'chatgpt.com' });
  const invalid16Policy = evaluatePolicy({ promptText: invalid16Prompt, regexMatches: invalid16Matches, riskAnalysis: invalid16Risk });

  assert.strictEqual(invalid16Matches.filter(m => m.category === 'credit_card' || m.category === 'national_id').length, 0, '16-digit non-Luhn number MUST produce 0 credit_card and national_id matches');
  assert.strictEqual(invalid16Matches.length, 0, 'Transaction reference 1111 2222 3333 4445 MUST produce 0 total regex matches');
  assert.strictEqual(invalid16Policy.riskScore, 0, 'Risk score MUST be 0');
  assert.strictEqual(invalid16Policy.action, 'allow', 'Action MUST be allow');
  console.log('  ✓ Verified: Invalid 16-digit number 1111 2222 3333 4445 produced 0 hits, score 0, action allow.');

  // 2. Valid 12-Digit Aadhaar Test (Positive Check)
  const aadhaarPrompt = 'My identity number is 5482 1928 3749.';
  const aadhaarMatches = runRegexChecks(aadhaarPrompt);
  assert.strictEqual(aadhaarMatches.some(m => m.category === 'national_id'), true, 'Valid 12-digit Aadhaar MUST match national_id');
  console.log('  ✓ Verified: Valid 12-digit Aadhaar 5482 1928 3749 matched national_id.');

  // 3. Valid 16-Digit Luhn Card Test (Positive Check: matches credit_card only, NOT national_id)
  const validCardPrompt = 'My card number is 4532 0150 1234 5671.';
  const validCardMatches = runRegexChecks(validCardPrompt);
  const validCardRisk = calculateRiskScore({ regexMatches: validCardMatches, destinationDomain: 'chatgpt.com' });
  const validCardPolicy = evaluatePolicy({ promptText: validCardPrompt, regexMatches: validCardMatches, riskAnalysis: validCardRisk });

  assert.strictEqual(validCardMatches.some(m => m.category === 'credit_card'), true, 'Valid Luhn 16-digit card MUST match credit_card');
  assert.strictEqual(validCardMatches.some(m => m.category === 'national_id'), false, 'Valid 16-digit card MUST NOT falsely trigger national_id');
  assert.strictEqual(validCardPolicy.action, 'block', 'Valid Luhn card MUST trigger BLOCK');
  console.log('  ✓ Verified: Valid 16-digit Luhn card 4532 0150 1234 5671 matched credit_card (0 national_id hits) and triggered BLOCK.');
  console.log('--- National ID Boundary Regression Tests Passed Successfully! ---\n');
}

async function main() {
  console.log('===============================================================');
  console.log('         AI GOVERNANCE LAYER — UNIT TEST SUITE RUNNER         ');
  console.log('===============================================================');

  try {
    runAllRegexTests();
    testNationalIdBoundaryRegression();
    testFixedFloorBypassProtection();
    testEmbeddedSecretSignalPreservation();
    await runAllFileGovernanceTests();
    await runAllBidirectionalTests();
    await runStoragePrivacyTests();
    await runInterceptionBypassTests();

    console.log('===============================================================');
    console.log('  SUCCESS: ALL UNIT TESTS PASSED (0 FAILURES, 100% SUCCESS)    ');
    console.log('===============================================================\n');
  } catch (err) {
    console.error('\n===============================================================');
    console.error('  FAILURE: UNIT TEST SUITE ENCOUNTERED AN ERROR');
    console.error('===============================================================');
    console.error(err.message);
    console.error(err.stack);
    process.exit(1);
  }
}

main();
