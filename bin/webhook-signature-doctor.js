#!/usr/bin/env node
import { auditWebhookSignatures, formatReport, loadJson } from '../src/index.js';
const args = process.argv.slice(2);
function help(){console.log(`webhook-signature-doctor\n\nAudit webhook signature verification configs for HMAC strength, timestamp tolerance, replay protection, raw-body safety, and secret rotation.\n\nUsage:\n  webhook-signature-doctor <webhooks.json> [options]\n\nOptions:\n  --profile <basic|strict>       Audit profile (default: basic)\n  --format <text|json|markdown>  Output format (default: text)\n  --fail-on-error                Exit non-zero when errors are found\n  --fail-on-warning              Exit non-zero on warnings or errors\n  -h, --help                     Show help\n\nExample:\n  webhook-signature-doctor webhooks.json --profile strict --fail-on-warning`)}
if(args.includes('-h')||args.includes('--help')||!args[0]){help();process.exit(0)}
let file=args[0],profile='basic',format='text',failOnError=false,failOnWarning=false;
for(let i=1;i<args.length;i++){const a=args[i]; if(a==='--profile')profile=args[++i]||profile; else if(a==='--format')format=args[++i]||format; else if(a==='--fail-on-error')failOnError=true; else if(a==='--fail-on-warning'){failOnWarning=true;failOnError=true} else {console.error(`Unknown option: ${a}`);process.exit(2)}}
if(!['basic','strict'].includes(profile)){console.error(`Invalid profile: ${profile}`);process.exit(2)}
if(!['text','json','markdown'].includes(format)){console.error(`Invalid format: ${format}`);process.exit(2)}
try{const r=auditWebhookSignatures(loadJson(file),{profile,failOnWarning}); console.log(formatReport(r,format)); if((failOnWarning&&(r.errors.length||r.warnings.length))||(failOnError&&r.errors.length))process.exit(1)}catch(e){console.error(`webhook-signature-doctor: ${e.message}`);process.exit(2)}
