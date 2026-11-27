# StegoGuard — Hybrid Stegomalware Detection, Adaptive Sanitization & Quarantine

Detects malicious payloads hidden in images (LSB pixel embedding and
appended/container payloads), sanitizes them, re-verifies the result
(fail-closed), and releases or quarantines each file with a SHA-256
chain-of-custody audit log.

## Results (held-out test set: 120 benign + 120 threat images)

| Configuration | Accuracy | F1 | FPR |
|---|---|---|---|
| **Original hybrid CNN model** (`logs/ablation_results.json`) | 0.750 | 0.667 | 0.000 — missed **all 60** LSB threats |
| **Improved fusion detector** (`logs/fusion_results.json`) | **1.000** | **1.000** | **0.000** |
| 5-fold cross-validation on the training set (fusion) | 0.992 ± 0.009 | | |

Ablation of the fusion detector (each branch alone vs. combined):

| Branch | Accuracy |
|---|---|
| D: WS / SPA / RS steganalysis only | 0.742 |
| C: file structure only | 0.750 |
| B: frequency (DCT/wavelet) + LSB stats only | 0.533 |
| D + C | 1.000 |
| **All branches (MLP fusion head)** | **1.000** |

Full pipeline run on the test set: 119/120 benign released clean; all 120
threats detected (119 sanitized + verified, 1 borderline case quarantined
for manual review); 1 borderline benign image quarantined (fail-closed).

> The benchmark is synthetic (`experiments/generate_synthetic_corpus.py`).
> Accuracy on real-world images will be lower and should be measured
> separately.

### What changed to raise accuracy from 75% to 100%

1. **New Branch D — quantitative LSB steganalysis** (`src/features/steganalysis.py`):
   Weighted-Stego (WS, avg-4 / KB predictors, bias-corrected), Sample Pair
   Analysis (SPA) and RS analysis, computed **per RGB channel**. The old
   LSB features converted to grayscale first, which mixes the channels and
   wipes out the LSB signal — that is why every LSB threat was missed.
2. **Fusion detector** (`src/models/fusion_detector.py`): concatenates all
   branches (55 features) and classifies with a neural-network MLP head.
3. **Structural false-positive fix** (`src/features/structure.py`): short
   signatures such as `MZ` and `#!/` appear by chance inside compressed PNG
   data, so ~1 in 6 clean images was being forced to a 0.95 threat score.
   They now count only in bytes appended after the image end marker.
4. **Sanitizer fix** (`src/sanitization/sanitizer.py`): zeroing every LSB
   (`& 0xFE`) left an all-zero LSB plane that the detector re-flagged, so
   ~40% of sanitized files failed verification. A 3×3 median filter now
   neutralizes 100% of LSB payloads with SSIM ≥ 0.967.

## Setup in PyCharm (Windows)

1. **File → Open** → select this `StegoGuard` folder (the one containing `main.py`).
2. **Interpreter**: Settings → Project → Python Interpreter → Add Interpreter →
   *Virtualenv* → *New*, location `.venv` (or select the existing `.venv` if present).
3. Open the PyCharm terminal and run:
   ```
   pip install -r requirements.txt
   ```
   (or just double-click `setup.bat`, which does steps 2–4 for you).
4. Use the ready-made run configurations (top-right dropdown):
   * **1 Train Fusion Detector** — trains and prints the results above
   * **2 Run Pipeline (CLI)** — runs on `data/benchmark/test`
   * **3 StegoGuard GUI** — Tkinter front-end
   * **4 Regenerate Synthetic Corpus** — rebuilds `data/benchmark`
5. Optional: right-click `src` is **not** required to be marked as a source
   root — every entry script adds the project root to `sys.path` itself.

### PyTorch and "An Application Control policy has blocked this file"

Windows 11 **Smart App Control** can block PyTorch's DLLs, which makes
`import torch` fail. PyTorch is now **optional**: the main pipeline, GUI and
fusion detector only need numpy / Pillow / scipy / scikit-learn. If torch
loads, the original residual-CNN branch is also run and its probability is
reported as `neural_prob` in the audit log. To install it:
`pip install -r requirements-torch.txt`.

## Command line

```
python experiments/train_fusion_detector.py      # train + metrics -> logs/fusion_results.json
python main.py -i data/benchmark/test            # run pipeline -> logs/pipeline_audit.json
python gui.py                                    # GUI
python experiments/train_and_ablate.py           # original CNN hybrid (needs torch)
```

## Project layout

```
main.py                     pipeline: detect -> sanitize -> verify -> release/quarantine
gui.py                      Tkinter GUI
src/features/               steganalysis (D), structure (C), frequency + LSB stats (B)
src/models/fusion_detector  fusion MLP (primary detector)
src/models/inference.py     inference engine (fusion + optional torch CNN)
src/models/hybrid_fusion.py original 3-branch PyTorch model (optional)
src/sanitization/           adaptive sanitizer
src/verification/           fail-closed verification gate (rescore + SSIM)
src/quarantine/             quarantine/release + audit report
experiments/                corpus generator, training, ablation
logs/                       trained models and metric JSON files
```
