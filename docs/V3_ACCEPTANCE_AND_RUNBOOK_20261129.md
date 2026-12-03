# VMware research-model acceptance

Master Plan v1.1. Integration base `61997691b3afc01f9f6b97710c77f9b1c4522786`. The sensor and model checks use a private v3 profile, the IoT-23 JSON artifact and the pinned experiment manifest. The raw session directory stays outside the repository.

## Reproduce the snapshot check

1. Verify VMnet2 Host-only, the guest NIC, routes, forwarding, synchronized clocks and running Zeek. Use the existing restricted export helper and SSH host key. For a v3 profile, the cooperative stop marker must be named `DA005_STOP.flag` directly inside the private profile output directory. Preserve any existing STOP or active-session marker.
2. Run `scripts/verify_zeek_model.py --model <private-model> --expected-sha256 <trusted-model-pin>` with the project Python interpreter. Obtain the model and manifest pins from the V3-2 benchmark. Keep the profile pin in the operator's independent record.
3. Build the frontend with `npm.cmd run typecheck`, `npm.cmd run lint` and `npm.cmd run build` in `frontend`. Use `scripts/launch_local_demo.ps1` with the private profile, its pin, a fresh session directory, the manifest, its pin, `-PublicCorpusManifest` and `-ConfirmHostOnly`. If local script execution is restricted, use the two underlying entry points directly.

   ```powershell
   .\.venv\Scripts\python.exe scripts/start_vmware_demo.py --profile <profile> --profile-sha256 <pin> --sessions <private-sessions> --manifest <manifest> --manifest-sha256 <pin> --public-corpus-manifest --confirm-hostonly
   # Second terminal, inside frontend
   npm.cmd run start
   ```

4. Open `http://127.0.0.1:3000/vmware-session`. Start a benign session, wait for its report and inspect model origin, snapshot flow count, linked flow count, predictions and evidence hashes. Reload and verify the same session. Exercise manual Unclassified triage on an available candidate and verify the report again. Start a second session and request STOP. Preserve both reports privately.
5. For the synthetic check use `/new-log-review` with the separately pinned fixture, prediction report, public-corpus checkbox and a separate private SQLite database. Record the outcome separately.

## Next offline comparison fixed before external scoring

Use the existing pinned training/validation groups and nine Zeek v1 fields. Compare the exported logistic regression at its locked threshold, a rule firing for TCP with measured zero responder packets, and a random forest with 200 trees, minimum leaf size 5, balanced class weights and seed 42. Reuse the TRAIN-only preprocessing. For the forest, select from the established threshold grid by validation F1, then fewer false positives, then higher threshold. Compare all three methods regardless of outcome.

Use the complete previously unused CTU IoT-23 capture 8-1 as a separate capture-level transfer test. The provider describes 10,403 labeled connections. Evaluate every row, check overlap with the original corpus, report missingness and class support and retain the original artifact. One additional capture cannot establish host-population uncertainty or VMware detection quality. [Stratosphere Laboratory dataset](https://www.stratosphereips.org/datasets-iot23)
