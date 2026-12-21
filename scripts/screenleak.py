"""Score Blindfold's text detectors on the public ScreenLeak image sample.

ScreenLeak (github.com/screenpipe/screenleak) is an open benchmark of
screenshots with every piece of private data boxed and labelled. This runs
Blindfold's OCR + detectors on its public sample and scores the masks the
way the benchmark's own scorer does (image/src/score.py): a gold box counts
as caught when a mask of the matching label overlaps it with IoU >= 0.30.

    git clone https://github.com/screenpipe/screenleak ~/dev/screenleak
    python scripts/screenleak.py ~/dev/screenleak/image
    python scripts/screenleak.py ~/dev/screenleak/image --detectors card,otp,api_key,email,person,phone,password,url,address,company,repo,channel

Uses Apple Vision on a Mac and RapidOCR elsewhere (pip install ".[rapidocr]").
"""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path

from PIL import Image

from blindfold import __version__
from blindfold.config import DEFAULT_DETECTORS, Policy
from blindfold.ocr import ocr_engine
from blindfold.redact import text_masks

# Blindfold mask kinds -> ScreenLeak labels.
LABELS = {
    "api_key": "secret", "private_key": "secret", "password": "secret",
    "email": "private_email", "card": "private_id", "otp": "private_id",
    "person": "private_person", "phone": "private_phone", "company": "private_company",
    "url": "private_url", "address": "private_address", "repo": "private_repo", "channel": "private_channel",
}
IOU = 0.30


def iou(a, b) -> float:
    ix = max(0, min(a[0] + a[2], b[0] + b[2]) - max(a[0], b[0]))
    iy = max(0, min(a[1] + a[3], b[1] + b[3]) - max(a[1], b[1]))
    inter = ix * iy
    union = a[2] * a[3] + b[2] * b[3] - inter
    return inter / union if inter > 0 and union > 0 else 0.0


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image_dir", type=Path, help="screenleak/image")
    ap.add_argument("--detectors", default=",".join(DEFAULT_DETECTORS))
    ap.add_argument("--ocr", default="auto", help="auto | vision | rapidocr")
    ap.add_argument("--misses", action="store_true", help="list every gold box that wasn't caught")
    a = ap.parse_args()

    policy = Policy()
    policy.detectors = [d for d in a.detectors.split(",") if d]
    ocr = ocr_engine(a.ocr)
    rows = [json.loads(l) for l in (a.image_dir / "corpus/sample/annotations_sample.jsonl").read_text().splitlines() if l.strip()]
    caught, total, wrong_on_clean = Counter(), Counter(), Counter()
    zero_leak = n_pii = n_clean = clean_flagged = 0
    ms = []
    for r in rows:
        img = Image.open(a.image_dir / r["image_path"]).convert("RGB")
        t0 = time.time()
        masks = text_masks(policy, ocr.read(img))
        ms.append((time.time() - t0) * 1000)
        preds = [((m.box[0], m.box[1], m.box[2] - m.box[0], m.box[3] - m.box[1]), LABELS.get(m.kind, m.kind)) for m in masks]
        used, missed = set(), []
        for span in r["spans"]:
            total[span["label"]] += 1
            best, best_iou = -1, 0.0
            for i, (box, label) in enumerate(preds):
                if i not in used and label == span["label"] and iou(span["bbox"], box) > best_iou:
                    best, best_iou = i, iou(span["bbox"], box)
            if best >= 0 and best_iou >= IOU:
                used.add(best)
                caught[span["label"]] += 1
            else:
                missed.append(span["label"])
        if r["spans"]:
            n_pii += 1
            zero_leak += not missed
            if a.misses and missed:
                print(f"  {r['id']}: missed {', '.join(missed)}")
        else:
            n_clean += 1
            clean_flagged += bool(preds)
            wrong_on_clean.update(m.kind for m in masks)
    ms.sort()
    print(json.dumps({
        "blindfold": __version__,
        "ocr": ocr.name,
        "detectors": policy.detectors,
        "images": len(rows),
        "zero_leak": f"{zero_leak}/{n_pii} = {zero_leak / n_pii:.0%}",
        "false_alarms_on_clean_images": f"{clean_flagged}/{n_clean}",
        "caught_by_label": {k: f"{caught[k]}/{total[k]}" for k in sorted(total)},
        "p50_ms_per_image": round(ms[len(ms) // 2]),
    }, indent=1))


if __name__ == "__main__":
    main()
