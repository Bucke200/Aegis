# Application encryption keys (task 15.3)

Detected leak values are stored in `detections.details` as AES-GCM envelopes
(`{"v": 1, "kid", "n", "c"}`) alongside masked previews; raw values are never
persisted and are returned only by the audited reveal endpoint to callers
holding the per-VIP `can_reveal_sensitive` grant.

## Configuration

Set `AEGIS_APP_ENCRYPTION_KEYS` (from the deployment secret store, never from
the repository) to JSON mapping key ids to base64-encoded 32-byte keys:

```json
{"active": "k1", "keys": {"k1": "<base64-32-byte-key>"}}
```

Generate a key with:

```bash
python -c "import base64,secrets;print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

Production startup (API and analysis worker) refuses to run when the setting
is missing or invalid. Outside production an empty setting uses a
per-process ephemeral key: values encrypted by one process cannot be
decrypted by another, so configure real keys for any multi-process setup.

## Rotation

1. Generate a new key and give it a new id (for example `k2`).
2. Set `{"active": "k2", "keys": {"k1": "<old>", "k2": "<new>"}}` in the
   secret store, keeping every previous key.
3. Restart the API and the analysis worker. New detections encrypt under
   `k2`; older envelopes still decrypt under `k1`, and reveal keeps working
   for them. There is no re-encryption batch job.
4. Retire an old key only once no stored envelope can reference it (for
   example after the incident retention period has passed). Removing a key
   makes its values undecryptable: reveal then answers a generic 409.

## Compromise

If a key is compromised, rotate the active key as above and remove the
compromised id: values under it become undecryptable rather than readable.
Successful reveals are in `audit_log` (`detection.revealed`, masked preview
only), which bounds who could have seen a value before rotation.
