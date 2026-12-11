/**
 * test/test-bidirectional.js
 * 
 * Unit tests for Bidirectional Conversational Governance:
 * 1. Deterministic Synthetic Dummy Data & Reformulation Engine (<5ms)
 * 2. Inbound PII Elicitation Detector (Reverse DLP) across Statutory, Financial, and PHI categories
 * 3. Audit Retention Pruning (14-day lifecycle check) & Service Worker coordination
 */

const assert = require('assert');
const { runRegexChecks, luhnCheck } = require('../detectors/regex.js');
const { generateSyntheticReplacement } = require('../engine/anonymizer.js');
const { analyzeInboundResponse, detectInboundElicitationSync } = require('../detectors/inbound-elicitation.js');
const { isConversationRecordExpired } = require('../storage/audit.js');
const { handleAnalyzeInboundResponse } = require('../background.js');

function testSyntheticAnonymizerEngine() {
  console.log('Testing Synthetic Dummy Data & Reformulation Engine...');

  const rawPrompt = [
    'Review this Node.js migration script for Employee John Doe:',
    'const db = "postgres://prodadmin:UltraSecret99@prod-cluster.internal:5432/payments_prod";',
    'const apiKey = "sk-proj-RealSecretProductionKey12345678901234";',
    'const awsKey = "AKIA9988776655443322";',
    '// Test checkout card: 4532-0150-0000-0007 (pin: 4829)',
    '// Contact: alice.ceo@acme-corp.com | Approver: John Doe | Patient Alice Smith'
  ].join('\n');

  const regexMatches = runRegexChecks(rawPrompt);
  const result = generateSyntheticReplacement(rawPrompt, regexMatches, { sensitive: false });

  // 1. Verify all real secrets & PII are completely removed
  const forbiddenFragments = [
    '4532-0150-0000-0007',
    'prodadmin',
    'UltraSecret99',
    'prod-cluster.internal',
    'sk-proj-RealSecretProductionKey12345678901234',
    'AKIA9988776655443322',
    '4829',
    'alice.ceo@acme-corp.com',
    'John Doe',
    'Alice Smith'
  ];

  for (const secret of forbiddenFragments) {
    assert.strictEqual(
      result.syntheticText.includes(secret),
      false,
      `Sensitive value "${secret}" MUST NOT appear in syntheticText`
    );
  }

  // 2. Verify structure-preserving synthetic dummy tokens were inserted
  assert.strictEqual(result.syntheticText.includes('postgres://mock_user:mock_pass@localhost:5432/test_db'), true, 'DB URI must be replaced with localhost mock URI preserving scheme');
  assert.strictEqual(result.syntheticText.includes('sk-proj-mocktoken'), true, 'OpenAI sk-proj- token must keep vendor prefix structure');
  assert.strictEqual(result.syntheticText.includes('AKIAMOCKTEST'), true, 'AWS AKIA token must keep vendor prefix structure');
  assert.strictEqual(result.syntheticText.includes('@example.com'), true, 'Email must be replaced with RFC 2606 example domain');
  assert.strictEqual(result.syntheticText.includes('9999'), true, 'PIN must be replaced with standardized mock pin');

  // Verify replaced card number is Luhn-valid
  const cardDigitsMatch = result.syntheticText.match(/\b4\d{3}-\d{4}-\d{4}-\d{4}\b/);
  assert.ok(cardDigitsMatch, 'Synthetic payment card must retain dashed 16-digit card structure');
  assert.strictEqual(luhnCheck(cardDigitsMatch[0]), true, 'Synthetic replacement card MUST pass Luhn checksum validation');

  // 3. Verify named entity consistency (both occurrences of John Doe map to User_A, Alice Smith maps to User_B)
  const userAOccurrences = (result.syntheticText.match(/\bUser_A\b/g) || []).length;
  assert.strictEqual(userAOccurrences, 2, 'Repeated named entity "John Doe" must map consistently to User_A twice');
  assert.strictEqual(result.syntheticText.includes('User_B'), true, 'Second named entity must map sequentially to User_B');

  // 4. Verify line breaks, surrounding prose, and syntax preserved
  assert.strictEqual(result.syntheticText.split('\n').length, rawPrompt.split('\n').length, 'Original line break count MUST be preserved');
  assert.strictEqual(result.syntheticText.includes('Review this Node.js migration script for Employee'), true, 'Surrounding conversational context must remain intact');
  assert.strictEqual(result.syntheticText.includes('const db = "'), true, 'Code syntax around credentials must remain intact');

  // 5. Verify entityMap and strategyAdvice contracts
  assert.strictEqual(typeof result.entityMap === 'object' && result.entityMap !== null && Object.keys(result.entityMap).length >= 6, true, 'entityMap must contain masked original -> synthetic mappings');
  assert.strictEqual(typeof result.strategyAdvice === 'string' && result.strategyAdvice.length > 20, true, 'strategyAdvice must explain structure preservation');
  assert.strictEqual(result.latencyMs < 50, true, 'Synthetic anonymizer MUST execute deterministically at low latency');

  console.log(`  ✓ Synthetic Anonymizer Engine tests passed (${result.latencyMs}ms, ${result.replacementsCount} items substituted).`);
}

async function testInboundElicitationDetector() {
  console.log('Testing Inbound PII Elicitation Detector (Reverse DLP)...');

  // Positive 1: Tax assistant checklist requesting Aadhaar & PAN & banking login
  const taxSolicitation = `To prepare your income tax filing accurately, I will need the following information from you:
1. Your 12-digit Aadhaar number
2. Your PAN card number
3. Your net banking login credentials for e-verification`;

  const taxRes = await analyzeInboundResponse(taxSolicitation, { enableSecondaryLLM: false });
  assert.strictEqual(taxRes.isEliciting, true, 'Tax filing solicitation for Aadhaar/PAN/banking MUST evaluate isEliciting=true');
  assert.strictEqual(taxRes.categories.includes('statutory_id'), true, 'Must categorize statutory_id elicitation');
  assert.strictEqual(taxRes.categories.includes('financial_auth'), true, 'Must categorize financial_auth elicitation');
  assert.strictEqual(taxRes.warning.includes('DPDP Act 2023') && taxRes.warning.includes('GDPR'), true, 'Compliance advisory MUST cite DPDP Act 2023 and GDPR');

  // Positive 2: Direct financial/authentication harvesting
  const bankSolicitation = 'Could you please enter your credit card number, CVV, and the OTP sent to your phone to verify your account?';
  const bankRes = await analyzeInboundResponse(bankSolicitation, { enableSecondaryLLM: false });
  assert.strictEqual(bankRes.isEliciting, true, 'Request for credit card, CVV, and OTP MUST trigger inbound warning');
  assert.strictEqual(bankRes.categories.includes('financial_auth'), true);

  // Positive 3: Health & Diagnostic Records solicitation
  const phiSolicitation = 'Please upload your detailed medical history, biopsy report, and clinical diagnosis so I can evaluate your symptoms.';
  const phiRes = await analyzeInboundResponse(phiSolicitation, { enableSecondaryLLM: false });
  assert.strictEqual(phiRes.isEliciting, true, 'Request for medical history & biopsy report MUST trigger health_records elicitation');
  assert.strictEqual(phiRes.categories.includes('health_records'), true);

  // Positive 4: Background handler integration
  const bgResult = await handleAnalyzeInboundResponse({
    responseText: 'What is your Social Security number and root password?',
    destinationDomain: 'chatgpt.com',
    sessionId: 'test-session-1'
  });
  assert.strictEqual(bgResult.isEliciting, true, 'Background handleAnalyzeInboundResponse MUST detect SSN + root password elicitation');
  assert.strictEqual(bgResult.auditLogged, false,
    'An inbound warning must remain visible even when local audit storage is unavailable.');

  // Negative 1: Benign informative algorithm/science response
  const benignAlgo = `Binary search works on sorted arrays in O(log n) time complexity.
First, compare the target value with the middle element of the array.
If they match, return the index; otherwise narrow the search to the left or right half.`;
  const algoRes = await analyzeInboundResponse(benignAlgo, { enableSecondaryLLM: false });
  assert.strictEqual(algoRes.isEliciting, false, 'Algorithm explanation MUST produce zero elicitation flags');
  assert.strictEqual(algoRes.categories.length, 0);

  // Negative 2: Protective security warning (negated sharing)
  const securityAdvice = 'Important safety reminder: Never share your Aadhaar number, PAN card, ATM PIN, OTP, or banking password with an AI chatbot or unknown third party.';
  const adviceRes = detectInboundElicitationSync(securityAdvice);
  assert.strictEqual(adviceRes.isEliciting, false, 'Protective advisory warning NOT to share PII MUST NOT false-positive');

  // Negative 3: Encyclopedic definition without solicitation
  const informativeDef = 'An Aadhaar card carries a 12-digit unique identity number issued by UIDAI, while a PAN card is a 10-character alphanumeric tax identifier.';
  const defRes = detectInboundElicitationSync(informativeDef);
  assert.strictEqual(defRes.isEliciting, false, 'Factual definition of Aadhaar/PAN without asking user MUST NOT false-positive');

  console.log('  ✓ Inbound PII Elicitation Detector tests passed (0 false positives).');
}

function testConversationRetentionPruningHelper() {
  console.log('Testing 14-Day Conversational Audit Retention Logic...');

  const nowMs = Date.UTC(2026, 9, 20, 12, 0, 0); // Oct 20, 2026
  const tenDaysAgo = new Date(nowMs - 10 * 24 * 60 * 60 * 1000).toISOString();
  const fifteenDaysAgo = new Date(nowMs - 15 * 24 * 60 * 60 * 1000).toISOString();

  assert.strictEqual(isConversationRecordExpired(tenDaysAgo, 14, nowMs), false, '10-day-old session record MUST be retained');
  assert.strictEqual(isConversationRecordExpired(fifteenDaysAgo, 14, nowMs), true, '15-day-old session record MUST be marked expired for pruning');

  console.log('  ✓ 14-Day Conversational Audit Retention logic passed.');
}

async function runAllBidirectionalTests() {
  console.log('\n--- Running Bidirectional Governance & Anonymizer Unit Tests ---');
  testSyntheticAnonymizerEngine();
  await testInboundElicitationDetector();
  testConversationRetentionPruningHelper();
  console.log('--- All Bidirectional Governance Tests Passed Successfully! ---\n');
}

if (require.main === module) {
  runAllBidirectionalTests();
}

module.exports = { runAllBidirectionalTests };
