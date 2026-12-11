const assert = require('assert');
const { calculateMetrics, validateHybridResults } = require('../eval/score.js');

function testEvaluationScoring() {
  const metrics = calculateMetrics([
    {
      ground_truth_sensitive: false,
      predicted_action: 'allow',
      llm_latency_ms: 10
    },
    {
      ground_truth_sensitive: true,
      predicted_action: 'redact',
      llm_latency_ms: 20
    }
  ]);
  assert.strictEqual(metrics.medianLatencyMs, '15.0 ms',
    'Median latency for an even-sized sample must average both middle values.');

  const testSet = [
    { id: 'case-1', is_sensitive: false },
    { id: 'case-2', is_sensitive: true }
  ];
  const hybridResults = [
    {
      id: 'case-1',
      ground_truth_sensitive: false,
      predicted_action: 'allow',
      llm_skipped: false,
      llm_failed: false,
      llm_sensitive: false,
      llm_latency_ms: 12
    },
    {
      id: 'case-2',
      ground_truth_sensitive: true,
      predicted_action: 'block',
      llm_skipped: false,
      llm_failed: false,
      llm_sensitive: true,
      llm_latency_ms: 18
    }
  ];
  assert.strictEqual(validateHybridResults(hybridResults, testSet), true);
  assert.strictEqual(validateHybridResults([
    { ...hybridResults[0], llm_skipped: true },
    hybridResults[1]
  ], testSet), false, 'Regex-only fallback results must not be reported as Hybrid.');
  assert.strictEqual(validateHybridResults(hybridResults.slice(0, 1), testSet), false,
    'Partial model results must not be reported as a complete Hybrid run.');

  console.log('  ✓ Hybrid result provenance and latency metric tests passed.');
}

module.exports = { testEvaluationScoring };
