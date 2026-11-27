import argparse
import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
  sys.path.insert(0, PROJECT_ROOT)
from src.models.inference import StegoInferenceEngine
from src.quarantine.manager import QuarantineManager
from src.sanitization.sanitizer import adaptive_sanitize
from src.utils.hashing import compute_hashes_and_size
from src.verification.verifier import verify_sanitized_artifact

SUPPORTED_EXTS = (".png", ".jpg", ".jpeg", ".bmp")


def run_pipeline(
    input_dir: str,
    quarantine_dir: str = "data/quarantine",
    release_dir: str = "data/released",
    sanitized_tmp_dir: str = "data/sanitized_staging",
    weights_path: str = "logs/hybrid_detector.pt",
    report_path: str = "logs/pipeline_audit.json",
    threat_threshold: float = 0.50,
    uncertainty_threshold: float = 0.85,
) -> list:
  engine = StegoInferenceEngine(weights_path=os.path.abspath(weights_path))
  print(f"[*] Detector backend: {engine.backend}")
  q_mgr = QuarantineManager(
      quarantine_dir=quarantine_dir, release_dir=release_dir
  )
  os.makedirs(sanitized_tmp_dir, exist_ok=True)

  seen_hashes = {}
  audit_records = []

  for root, _, files in os.walk(os.path.abspath(input_dir)):
    for fname in sorted(files):
      if not fname.lower().endswith(SUPPORTED_EXTS):
        continue
      fpath = os.path.join(root, fname)
      file_meta = compute_hashes_and_size(fpath)

      if file_meta["sha256"] in seen_hashes:
        disp = q_mgr.quarantine_file(
            fpath,
            reason=f"DUPLICATE_ARTIFACT_OF:{seen_hashes[file_meta['sha256']]}",
            copy_mode=True,
        )
        audit_records.append({
            "file": fpath,
            "sha256": file_meta["sha256"],
            "stage": "DEDUPLICATION",
            "disposition": disp,
        })
        continue
      seen_hashes[file_meta["sha256"]] = fpath

      detection = engine.analyze(fpath)
      score = detection["threat_score"]
      unc = detection["uncertainty"]

      if score < threat_threshold and unc < uncertainty_threshold:
        disp = q_mgr.release_file(fpath, reason="CLEAN_VERIFIED_AT_INGEST")
        audit_records.append({
            "file": fpath,
            "sha256": file_meta["sha256"],
            "detection": detection,
            "disposition": disp,
        })
        continue

      if unc >= uncertainty_threshold and score < 0.75:
        disp = q_mgr.quarantine_file(
            fpath,
            reason=f"HIGH_UNCERTAINTY_ABSTENTION (entropy={unc})",
            copy_mode=True,
        )
        audit_records.append({
            "file": fpath,
            "sha256": file_meta["sha256"],
            "detection": detection,
            "disposition": disp,
        })
        continue

      san_result = adaptive_sanitize(
          fpath,
          output_dir=sanitized_tmp_dir,
          threat_category=detection["threat_category"],
      )

      ver_result = verify_sanitized_artifact(
          original_path=fpath,
          sanitized_path=san_result["sanitized_path"],
          inference_engine=engine,
      )

      if ver_result["verification_passed"]:
        disp = q_mgr.release_file(
            san_result["sanitized_path"],
            reason=(
                f"SANITIZED_AND_VERIFIED ({san_result['sanitization_method']})"
            ),
        )
      else:
        disp = q_mgr.quarantine_file(
            fpath,
            reason="POST_SANITIZATION_VERIFICATION_FAILED",
            copy_mode=True,
        )

      audit_records.append({
          "file": fpath,
          "sha256": file_meta["sha256"],
          "detection": detection,
          "sanitization": san_result,
          "verification": ver_result,
          "disposition": disp,
      })

  q_mgr.write_audit_report(audit_records, report_path=report_path)
  return audit_records


def main():
  parser = argparse.ArgumentParser(
      description=(
          "Hybrid Deep Learning Stegomalware Detection, Adaptive Sanitization"
          " & Quarantine"
      )
  )
  parser.add_argument(
      "-i",
      "--input",
      default=os.path.join(PROJECT_ROOT, "data", "benchmark", "test"),
      help="Directory of images to inspect (default: data/benchmark/test)",
  )
  parser.add_argument(
      "-q", "--quarantine", default=os.path.join(PROJECT_ROOT, "data", "quarantine"), help="Quarantine directory"
  )
  parser.add_argument(
      "-r", "--release", default=os.path.join(PROJECT_ROOT, "data", "released"), help="Verified release directory"
  )
  parser.add_argument(
      "-o",
      "--report",
      default=os.path.join(PROJECT_ROOT, "logs", "pipeline_audit.json"),
      help="Audit JSON output path",
  )
  args = parser.parse_args()

  # Resolve user paths against the caller's directory, then run from the
  # project root so the default logs/ and data/ paths always resolve.
  input_dir = os.path.abspath(args.input)
  quarantine_dir = os.path.abspath(args.quarantine)
  release_dir = os.path.abspath(args.release)
  report_path = os.path.abspath(args.report)
  os.chdir(PROJECT_ROOT)

  records = run_pipeline(
      input_dir=input_dir,
      quarantine_dir=quarantine_dir,
      release_dir=release_dir,
      report_path=report_path,
  )
  print(
      f"[+] Processed {len(records)} image(s). Audit report saved to"
      f" {report_path}"
  )


if __name__ == "__main__":
  main()