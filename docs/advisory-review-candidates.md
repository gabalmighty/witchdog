# Check local review candidates

Use the optional validator to check structured notes against a local copy of `data/intel/latest.json`.
This check uses no network, model, or credentials. It does not change the feed or publish notes.
Use a trusted copy of the feed. The schema check does not authenticate its origin.

1. Get the SHA-256 digest for an advisory ID in your local copy:

       python3 tools/validate_review_candidates.py --feed data/intel/latest.json --advisory-digest cisa-kev:CVE-2002-0367

2. Save the following JSON as a local review file. Replace `DIGEST_FROM_STEP_1` with the digest.

   ```json
   {
     "schema_version": 1,
     "candidates": [
       {
         "advisory_id": "cisa-kev:CVE-2002-0367",
         "advisory_sha256": "DIGEST_FROM_STEP_1",
         "note": "check_vendor_guidance"
       }
     ]
   }
   ```

3. Check the notes against the same local feed:

       python3 tools/validate_review_candidates.py --feed data/intel/latest.json --candidates local-review.json

On Windows, use `py -3` in place of `python3`.

Use one of these note values: `check_source_metadata`, `check_vendor_guidance`, or `check_duplicate_coverage`.
The validator accepts up to 200 candidates and 256,000 bytes, with one candidate per advisory ID.
The digest covers the complete advisory row as JSON with sorted keys, ASCII escapes, and no separator whitespace.
A row change invalidates its old digest. Changes to other rows do not invalidate it.

Success reports the candidate count and SHA-256 digest of the exact feed bytes, without echoing advisory or note text.
A failed check returns exit code 2 and a fixed HOLD message. Free text, extra fields, and duplicate JSON keys fail validation.
Success confirms the references and note format. A human still decides whether the notes are useful.
