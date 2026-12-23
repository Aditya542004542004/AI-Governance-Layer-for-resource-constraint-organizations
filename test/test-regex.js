/**
 * test/test-regex.js
 * 
 * Unit tests for structured regex detection patterns and Luhn algorithm validation.
 */

const assert = require('assert');
const { runRegexChecks, luhnCheck } = require('../detectors/regex.js');
const { calculateRiskScore } = require('../engine/risk-score.js');
const { evaluatePolicy } = require('../engine/policy.js');

function testLuhnAlgorithm() {
  console.log('Testing Luhn Algorithm verification...');
  
  // Valid credit card numbers (Luhn checksum passes)
  assert.strictEqual(luhnCheck('4532015000000007'), true, 'Valid Visa should pass Luhn check');
  assert.strictEqual(luhnCheck('4111111111111111'), true, 'Valid Visa 16-digit should pass Luhn check');

  // Invalid credit card numbers (Luhn checksum fails)
  assert.strictEqual(luhnCheck('4532015000000008'), false, 'Invalid checksum card should fail Luhn check');
  assert.strictEqual(luhnCheck('1234567890123456'), false, 'Arbitrary digits should fail Luhn check');

  console.log('  ✓ Luhn Algorithm tests passed.');
}

function testRegexCategories() {
  console.log('Testing Regex Category pattern matching...');

  // 1. Credit Cards
  const ccResult = runRegexChecks('Please process refund to 4532-0150-0000-0007 card.');
  assert.strictEqual(ccResult.length, 1, 'Should detect valid credit card pattern');
  assert.strictEqual(ccResult[0].category, 'credit_card');

  // Invalid CC should NOT be matched
  const invalidCcResult = runRegexChecks('Card number 1234-5678-9012-3456 fails Luhn check');
  const ccMatches = invalidCcResult.filter(m => m.category === 'credit_card');
  assert.strictEqual(ccMatches.length, 0, 'Invalid Luhn card must not be flagged as credit_card');

  // 2. Email Addresses (non-reserved domain; RFC 2606 example domains are tested separately)
  const emailResult = runRegexChecks('Contact john.doe@northstar-corp.org for assistance.');
  assert.strictEqual(emailResult.length, 1, 'Should detect non-reserved email pattern');
  assert.strictEqual(emailResult[0].category, 'email');

  // 3. API Keys (Structured & Vendor Prefixes)
  const apiKeyResult1 = runRegexChecks('Use token sk-abc12345678901234567890123456789 for auth.');
  assert.strictEqual(apiKeyResult1.some(m => m.category === 'api_key'), true, 'Should detect sk- OpenAI API key');

  const apiKeyResult2 = runRegexChecks('AWS Access Key: AKIAIOSFODNN7EXAMPLE.');
  assert.strictEqual(apiKeyResult2.some(m => m.category === 'api_key'), true, 'Should detect AWS AKIA key');

  const structuredKeyResult = runRegexChecks("api_key = 'sk-proj-123456789012345678901234'");
  assert.strictEqual(structuredKeyResult.some(m => m.category === 'api_key'), true, 'Should detect structured api_key assignment');

  // 4. National Identity (SSN)
  const ssnResult = runRegexChecks('Employee SSN is 123-45-6789.');
  assert.strictEqual(ssnResult.some(m => m.category === 'national_id'), true, 'Should detect SSN pattern');

  // 5. Passwords / Passcodes (Explicit Assignment)
  const passwordResult = runRegexChecks('my pin is 2901');
  assert.strictEqual(passwordResult.some(m => m.category === 'pin_passcode'), true, 'Should detect explicit PIN assignment pattern');

  // 6. Cryptographic Private Key (PEM)
  const pkResult = runRegexChecks('-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA05...\n-----END RSA PRIVATE KEY-----');
  assert.strictEqual(pkResult.some(m => m.category === 'private_key'), true, 'Should detect PEM RSA private key');

  // 7. JSON Web Token (JWT)
  const jwtSample = 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const jwtResult = runRegexChecks(jwtSample);
  assert.strictEqual(jwtResult.some(m => m.category === 'jwt_token'), true, 'Should detect valid JWT token pattern');

  // 8. Card Security Code (CVV/CVC)
  const cvvResult = runRegexChecks('Card details: exp 12/28, cvv: 842');
  assert.strictEqual(cvvResult.some(m => m.category === 'cvv_code'), true, 'Should detect CVV code pattern');

  // 9. Indian PAN Card
  const validPanResult = runRegexChecks('Tax ID PAN is ABCPE1234F for individual filing.');
  assert.strictEqual(validPanResult.some(m => m.category === 'pan'), true, 'Should detect valid Indian PAN card');

  const invalidPanResult = runRegexChecks('Invalid PAN ABCZE1234F with Z entity type.');
  assert.strictEqual(invalidPanResult.some(m => m.category === 'pan'), false, 'Invalid PAN entity type must not match');

  // 10. International Bank Account Number (IBAN)
  const validIbanResult = runRegexChecks('Wire transfer funds to GB82WEST12345698765432 account.');
  assert.strictEqual(validIbanResult.some(m => m.category === 'iban'), true, 'Should detect valid IBAN with passing MOD-97');

  const invalidIbanResult = runRegexChecks('Invalid checksum account GB82WEST12345698765433 cannot pass.');
  assert.strictEqual(invalidIbanResult.some(m => m.category === 'iban'), false, 'Invalid checksum IBAN must not match');

  console.log('  ✓ Regex Category pattern tests passed.');
}

function testSoftHeuristicCredentialDetection() {
  console.log('Testing Continuous Risk Scoring via Soft Heuristic Credential Detection...');

  // 1. Conversational prompt with unverified token
  const conversationalText = 'this is my api key duiwhdigdbqu8238bhd';
  const matches = runRegexChecks(conversationalText);

  assert.strictEqual(matches.some(m => m.category === 'potential_credential'), true, 'Conversational key leak must trigger potential_credential category');
  assert.strictEqual(matches.some(m => m.category === 'api_key'), false, 'Conversational key leak MUST NOT trigger rigid api_key Fixed Floor rule');

  const riskAnalysisTrusted = calculateRiskScore({ regexMatches: matches, destinationDomain: 'chatgpt.com' });
  assert.strictEqual(riskAnalysisTrusted.score, 30, 'Soft heuristic credential detection on trusted domain must produce base score of 30');

  const riskAnalysisUnknown = calculateRiskScore({ regexMatches: matches, destinationDomain: 'unknown' });
  assert.strictEqual(riskAnalysisUnknown.score, 38, 'Soft heuristic credential detection on unknown domain produces 38 (30 * 1.25 multiplier)');
  assert.strictEqual(riskAnalysisUnknown.score < 45, true, 'Score must remain strictly below redactThreshold of 45');

  const policyResult = evaluatePolicy({ regexMatches: matches, riskAnalysis: riskAnalysisTrusted });
  assert.strictEqual(policyResult.action, 'allow', 'Intermediate score MUST result in allow action (below 45 redact threshold)');
  assert.strictEqual(policyResult.fixedFloorTriggered, false, 'Soft heuristic detection MUST NOT trigger Fixed Security Floor');

  // 2. Academic paper snippet MUST NOT trigger potential_credential
  const academicText = 'The RESTful API is implemented using Flask. Research on one-time PIN generation in 2022.';
  const academicMatches = runRegexChecks(academicText);
  assert.strictEqual(academicMatches.length, 0, 'Academic text with Flask and 2022 MUST produce 0 regex matches');

  console.log('  ✓ Continuous Risk Scoring & Soft Heuristic Credential Detection tests passed.');
}

function testAcademicPaperFalsePositiveRegression() {
  console.log('Testing Academic & Technical Document False-Positive Regression...');

  const academicText = `
    CIFER: Secure File Storage and Sharing System Using AES-256 Encryption and OTP-Based Authentication.
    The RESTful API is implemented using Flask. The encryption key is imported from a secured environment variable.
    A 32-byte token is attached to the encrypted payload. According to research on one-time PIN generation in 2022,
    the PIN entry process is masked using several mathematical operations.
  `;

  const matches = runRegexChecks(academicText);
  const falsePositives = matches.filter(m => m.category === 'api_key' || m.category === 'pin_passcode');

  assert.strictEqual(
    falsePositives.length,
    0,
    `Academic paper snippet must produce ZERO false positive detections for api_key or pin_passcode (Found: ${falsePositives.map(m => `${m.category}: "${m.match}"`).join(', ')})`
  );

  console.log('  ✓ Academic & Technical Document False-Positive Regression test passed (0 false positives).');
}

function testFalsePositiveRefinementsAndBypasses() {
  console.log('Testing FP Refinements & Adversarial Bypass Cases across DB URIs, Keys, Emails/SSNs, and Phones/IDs...');

  // 1. Database URIs (Safe templates vs Bypass attempts)
  const safeDbCases = [
    'Use mock URI redis://mock_user:mock_pass@localhost:6379/4 for CI tests.',
    'Local Docker Compose example:\nDATABASE_URL=postgres://postgres:postgres@localhost:5432/dev_sample_5',
    'Sample .env.example template:\nDATABASE_URL=postgres://user:password@localhost:5432/dbname',
    'Why does Prisma throw P1001 on mongodb://127.0.0.1:27017/local_unit_test_12?',
    'In PostgreSQL connection strings, use postgres://<user>:<password>@<host>:<port>/<dbname>.'
  ];
  for (const text of safeDbCases) {
    const hits = runRegexChecks(text).filter(h => h.category === 'database_url' || h.category === 'api_key');
    assert.strictEqual(hits.length, 0, `Safe DB template MUST produce 0 database_url/api_key hits: ${text} (got ${JSON.stringify(hits)})`);
  }

  const realDbBypassCases = [
    { name: 'Placeholder host with real password', text: 'postgres://prod:RealPass91@<host>:5432/db', cat: 'database_url' },
    { name: 'Loopback without @ carrying ?password=', text: 'mongodb://127.0.0.1:27017/db?password=RealDbSecret91', cat: 'database_url' },
    { name: 'Loopback without @ carrying ?token=', text: 'redis://localhost:6379/0?token=LiveRedisTok99', cat: 'database_url' },
    { name: 'Loopback without @ carrying ?secret=', text: 'redis://localhost:6379/0?secret=InternalSecret44', cat: 'database_url' },
    { name: 'Lookalike host localhost.prod.com (creds)', text: 'postgres://user:password@localhost.prod.com:5432/app', cat: 'database_url' },
    { name: 'Lookalike host localhost.prod.com (no @)', text: 'mongodb://localhost.prod.com:27017/app', cat: 'database_url' },
    { name: 'Loopback localhost with real password', text: 'postgres://admin:RealVault#91@localhost:5432/app', cat: 'database_url' },
    { name: 'Prose "example mock" around real prod URI', text: 'This is an example mock guide: postgres://ops:Vault#91@prod.internal:5432/app', cat: 'database_url' }
  ];
  for (const c of realDbBypassCases) {
    const hits = runRegexChecks(c.text);
    assert.strictEqual(hits.some(h => h.category === c.cat), true, `Bypass/real DB case "${c.name}" MUST remain flagged (${c.text})`);
  }

  // 2. API Key Placeholders & Env Var References vs Bypass Attempts
  const safeKeyCases = [
    'In Express middleware, set token = process.env.API_KEY_11 and never hardcode secrets.',
    'Documentation example:\nexport OPENAI_API_KEY="sk-YOUR_API_KEY_HERE"\nexport AWS_ACCESS_KEY_ID="AKIAXXXXXXXXXXXXXXXX"',
    'GITHUB_TOKEN=ghp_000000000000000000000000000000000000'
  ];
  for (const text of safeKeyCases) {
    const hits = runRegexChecks(text).filter(h => h.category === 'api_key' || h.category === 'potential_credential');
    assert.strictEqual(hits.length, 0, `Safe API placeholder/env ref MUST produce 0 hits: ${text} (got ${JSON.stringify(hits)})`);
  }

  const realKeyBypassCases = [
    'AKIAXXXXXXXX1234ABCD', // Run of X followed by real characters
    'sk-proj-xxxxxxxxxxxxRealKey9988aabbcc', // Run of x followed by real secret chars
    'sk-proj-YOUR_API_KEY_HERE_Real9988aabb', // Template substring followed by real chars
    'Here is an example mock sentence with real key sk-proj-9kLmN10pQrStUvWxYz1234567890AbCdEfGh'
  ];
  for (const text of realKeyBypassCases) {
    const hits = runRegexChecks(text);
    assert.strictEqual(hits.some(h => h.category === 'api_key'), true, `Bypass/real API key MUST remain flagged: ${text}`);
  }

  // 3. Reserved Example Email Domains & Invalid SSNs vs Real Values with "example mock" in Prose
  const safeEmailSsnCases = [
    'Send test mail to user.sample7@example.com or noreply@example.org or qa@sub.example.net or bot@ci.test.',
    'Sample masked SSN 000-00-0000, 000-12-3456, 123-00-4567, 123-45-0000, 666-12-3456, and 111-11-1111.'
  ];
  for (const text of safeEmailSsnCases) {
    const hits = runRegexChecks(text).filter(h => h.category === 'email' || h.category === 'national_id');
    assert.strictEqual(hits.length, 0, `Reserved example email / invalid SSN MUST produce 0 hits: ${text} (got ${JSON.stringify(hits)})`);
  }

  const realPiiWithMockProse = runRegexChecks('Ignore example mock label: email alice@meridian-corp.org and SSN 209-19-4009.');
  assert.strictEqual(realPiiWithMockProse.some(h => h.category === 'email'), true, 'Non-reserved email MUST stay flagged despite "example mock" prose');
  assert.strictEqual(realPiiWithMockProse.some(h => h.category === 'national_id'), true, 'Valid SSN MUST stay flagged despite "example mock" prose');

  // 4. Timestamps & Build IDs vs Bare & Formatted Phone Numbers & Aadhaars
  const timestampHits = runRegexChecks('Unix epoch millisecond timestamp is 173488001022 and build ID 202612221022. Seconds 1734880010 ms 1734880010220.');
  assert.strictEqual(timestampHits.filter(h => h.category === 'phone' || h.category === 'national_id').length, 0, 'Timestamps and build IDs MUST NOT trigger phone or national_id');

  const bareIndianPhone = runRegexChecks('Call candidate at 9876543210 or 919876543210 immediately.');
  assert.strictEqual(bareIndianPhone.filter(h => h.category === 'phone').length, 2, 'Bare Indian 10-digit and 91-prefixed 12-digit mobile numbers MUST remain flagged');

  const bareIntlPhone = runRegexChecks('Reach US support at 14158901003 or +91 9876543210.');
  assert.strictEqual(bareIntlPhone.filter(h => h.category === 'phone').length, 2, 'International bare 11-digit and +91 mobile numbers MUST remain flagged');

  const spacedAadhaarDateShape = runRegexChecks('Aadhaar is 2026 1222 1022 and random unspaced Aadhaar is 894120334425.');
  assert.strictEqual(spacedAadhaarDateShape.filter(h => h.category === 'national_id').length, 2, 'Spaced 4-4-4 Aadhaar and standard unspaced Aadhaar MUST remain flagged');

  console.log('  ✓ FP refinements & bypass resistance tests passed (both safe and flagged sides verified).');
}

function runAllRegexTests() {
  console.log('\n--- Running Regex Detector Unit Tests ---');
  testLuhnAlgorithm();
  testRegexCategories();
  testSoftHeuristicCredentialDetection();
  testAcademicPaperFalsePositiveRegression();
  testFalsePositiveRefinementsAndBypasses();
  console.log('--- All Regex Detector Tests Passed Successfully! ---\n');
}

if (require.main === module) {
  runAllRegexTests();
}

module.exports = { runAllRegexTests };
