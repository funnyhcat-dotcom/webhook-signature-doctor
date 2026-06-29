# Demo

```bash
node bin/webhook-signature-doctor.js examples/good.json --profile strict
```

Expected result: grade A.

```bash
node bin/webhook-signature-doctor.js examples/bad.json --format markdown
```

Expected result: findings for weak algorithm, missing raw-body verification, unsafe compare, inline secret, long replay window, and unsigned bypass.
