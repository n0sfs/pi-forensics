"""Hashes what a finished job wrote, for the case record and Verify All Evidence."""
import os

from core.folder_manifest import sha256_of_file, write_folder_manifest
from core.jobs import snapshot_job, update_job


def record_output_hashes(report_data, output_path, append_log):
    """Hashes what a finished phone acquisition or recovery run wrote, before it is reported
    complete: one file directly, a folder through a manifest of every file.
    Verify All Evidence re-checks the same record later."""
    update_job(status="Hashing the files (SHA-256)...")
    append_log("[*] Hashing the files (SHA-256)...")
    params = report_data.setdefault("acquisition_parameters", {})
    try:
        if os.path.isfile(output_path):
            digest = sha256_of_file(output_path)
            append_log(f"[+] SHA-256: {digest}")
        else:
            made = write_folder_manifest(
                output_path, report_data.get("case_metadata"), should_stop=lambda: snapshot_job()["status"] == "Stopped",
                progress=lambda n: update_job(status=f"Hashing the files (SHA-256)... {n:,} done"))
            if made is None:
                raise OSError("stopped before every file was hashed")
            digest = made["manifest_sha256"]
            params["manifest_path"], params["file_count"] = made["manifest_path"], made["file_count"]
            append_log(f"[+] Hashed {made['file_count']:,} file(s): {os.path.basename(made['manifest_path'])} "
                       f"(SHA-256 of the list: {digest})")
            if made["unreadable"]:
                params["files_not_hashed"] = made["unreadable"]
                append_log(f"[!] {made['unreadable']} file(s) could not be read back and are not hashed - the list names them.")
        report_data["computed_verification_hashes"] = {"sha256": digest}
    except OSError as e:
        params["hashing_failed"] = str(e)
        append_log(f"[!] No hash was recorded for these files: {e}")
