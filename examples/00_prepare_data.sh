#!/bin/bash
# ============================================================
# Data Preparation for Nemotron 3 Super Pruning Pipeline
#
# Converts raw text data into Megatron-compatible binary format.
# This example uses WikiText-103; replace with your own dataset
# for production use.
#
# Run inside: nvcr.io/nvidia/nemo:26.02
# ============================================================

set -euo pipefail

DATA_DIR="/data"
OUTPUT_DIR="/data/tokenized"
TOKENIZER="nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-Base-BF16"
WORKERS=32

mkdir -p "${OUTPUT_DIR}"

# --- Step 1: Download example dataset ---
echo "=== Downloading WikiText-103 ==="
cd "${DATA_DIR}"
if [ ! -f "wiki_train.jsonl" ]; then
    wget -q https://s3.amazonaws.com/research.metamind.io/wikitext/wikitext-103-raw-v1.zip
    unzip -o wikitext-103-raw-v1.zip

    echo "=== Converting to JSONL ==="
    python3 -c "
import json

for split, infile, outfile in [
    ('train', 'wikitext-103-raw/wiki.train.raw', 'wiki_train.jsonl'),
    ('valid', 'wikitext-103-raw/wiki.valid.raw', 'wiki_valid.jsonl'),
    ('test',  'wikitext-103-raw/wiki.test.raw',  'wiki_test.jsonl'),
]:
    count = 0
    with open(infile) as f, open(outfile, 'w') as out:
        for line in f:
            line = line.strip()
            if line and not line.startswith('='):
                out.write(json.dumps({'text': line}) + '\n')
                count += 1
    print(f'{split}: {count} lines → {outfile}')
"
fi

# --- Step 2: Tokenize for Megatron ---
echo "=== Tokenizing training data ==="
python /opt/NeMo/scripts/nlp_language_modeling/preprocess_data_for_megatron.py \
    --input="${DATA_DIR}/wiki_train.jsonl" \
    --json-keys=text \
    --tokenizer-library=huggingface \
    --tokenizer-type="${TOKENIZER}" \
    --dataset-impl=mmap \
    --output-prefix="${OUTPUT_DIR}/wiki_train" \
    --append-eod \
    --workers="${WORKERS}"

echo "=== Tokenizing validation data ==="
python /opt/NeMo/scripts/nlp_language_modeling/preprocess_data_for_megatron.py \
    --input="${DATA_DIR}/wiki_valid.jsonl" \
    --json-keys=text \
    --tokenizer-library=huggingface \
    --tokenizer-type="${TOKENIZER}" \
    --dataset-impl=mmap \
    --output-prefix="${OUTPUT_DIR}/wiki_valid" \
    --append-eod \
    --workers="${WORKERS}"

echo "=== Data preparation complete ==="
echo "Output files:"
ls -lh "${OUTPUT_DIR}"/wiki_*
