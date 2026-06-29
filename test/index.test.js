import test from 'node:test';
import assert from 'node:assert/strict';
import { auditWebhookSignatures, formatReport } from '../src/index.js';

test('passes strong strict provider config', () => {
  const report = auditWebhookSignatures({ team:'api', failureStatus:401, maxBodyBytes:1000, localDevelopmentPolicy:'signed local forwarding', loggingPolicy:'no secrets', providers:[{ name:'stripe', algorithm:'hmac-sha256', signatureHeader:'Stripe-Signature', timestampHeader:'Stripe-Signature', toleranceSeconds:300, secretEnv:'STRIPE_WEBHOOK_SECRET', rawBody:true, timingSafeEqual:true, replayProtection:true, secretRotation:true, testVector:'fixture.json' }]}, { profile:'strict', failOnWarning:true });
  assert.equal(report.ok, true);
  assert.equal(report.grade, 'A');
});

test('catches disabled verification and unsafe comparison', () => {
  const report = auditWebhookSignatures({ providers:[{ name:'bad', algorithm:'md5', signatureHeader:'x', secret:'inline', rawBody:false, verify:false }] });
  assert.equal(report.ok, false);
  assert.match(report.errors.join('\n'), /weak or unsupported|not acceptable/);
  assert.match(report.errors.join('\n'), /raw request body/);
  assert.match(report.errors.join('\n'), /constant-time/);
  assert.match(report.errors.join('\n'), /disabled/);
});

test('supports single object shape', () => {
  const report = auditWebhookSignatures({ name:'github', algorithm:'hmac-sha256', signatureHeader:'X-Hub-Signature-256', secretEnv:'GITHUB_WEBHOOK_SECRET', rawBody:true, timingSafeEqual:true });
  assert.equal(report.providers, 1);
});

test('formats json and markdown', () => {
  const report = auditWebhookSignatures({ providers: [] });
  assert.doesNotThrow(() => JSON.parse(formatReport(report, 'json')));
  assert.match(formatReport(report, 'markdown'), /Webhook Signature Doctor Report/);
});
