# Pruning and Continued Pretraining: Nemotron 3 Super 120B

A practical guide to pruning NVIDIA Nemotron 3 Super 120B-A12B and running continued pretraining to recover accuracy after weight removal.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Prerequisites & Hardware](#2-prerequisites--hardware)
3. [Container & Environment Setup](#3-container--environment-setup)
4. [Download the Checkpoint](#4-download-the-checkpoint)
5. [Prepare Training Data](#5-prepare-training-data)
6. [Pruning](#6-pruning)
7. [Continued Pretraining](#7-continued-pretraining)
8. [Knowledge Distillation (Optional)](#8-knowledge-distillation-optional)
9. [Validation](#9-validation)
10. [Full End-to-End Script](#10-full-end-to-end-script)

---

## 1. Architecture Overview

Nemotron 3 Super 120B-A12B is a hybrid Mamba-Transformer-MoE model:

| Parameter | Value |
|---|---|
| Total parameters | 120.6B |
| Active parameters (per forward pass) | 12.7B |
| Layers | 88 |
| Model dimension | 4096 |
| Q-heads / KV-heads | 32 / 2 |
| Total experts per MoE layer | 512 |
| Active experts (top-k) | 22 |
| MoE latent dimension | 1024 |
| MTP layers (shared weight) | 2 |
| Context length | up to 1M tokens |

The model interleaves Mamba-2, LatentMoE, and Attention layers. Pruning strategies must account for this hybrid layout — you cannot blindly drop layers without understanding which type each layer is.

---

## 2. Prerequisites & Hardware

### Minimum hardware for pruning
- **Pruning (importance calibration):** 8x H100-80GB or 8x A100-80GB GPUs (single node). Pruning runs forward passes only — no backward.
- **Continued pretraining:** Multi-node GPU cluster. The full model requires TP=4, EP=8 minimum. For a pruned model with fewer parameters, requirements scale down proportionally.

### Software
- NVIDIA Driver 535+ with CUDA 12.x
- Docker with NVIDIA Container Toolkit (`nvidia-docker2`)
- `huggingface-cli` for downloading checkpoints
- Sufficient storage: ~250GB for BF16 checkpoint + tokenized data

---

## 3. Container & Environment Setup

Use the public NVIDIA NeMo Framework container from NGC.

```bash
# Pull the latest public NeMo Framework container
docker pull nvcr.io/nvidia/nemo:26.02

# Launch with all GPUs, shared memory, and workspace mount
docker run --gpus all --ipc=host --ulimit memlock=-1 \
  -v /path/to/your/workspace:/workspace \
  -v /path/to/your/data:/data \
  -v /path/to/your/checkpoints:/checkpoints \
  -w /workspace \
  -it nvcr.io/nvidia/nemo:26.02 bash
```

> **Note:** If you need the exact container used for the Nemotron 3 Super training recipe, the internal container is `nvcr.io/nvidian/nemo:26.02.super.rc4` — but this is internal to NVIDIA. The public `nvcr.io/nvidia/nemo:26.02` container contains all the required NeMo and Megatron-Core libraries.

### Verify installation inside the container

```bash
python -c "import nemo; print(nemo.__version__)"
python -c "from nemo.collections import llm; print('NeMo LLM collection loaded')"
python -c "import megatron.core; print('Megatron-Core loaded')"
```

---

## 4. Download the Checkpoint

Download the BF16 base model from Hugging Face (the base model is best for pruning + continued pretraining, since it hasn't been SFT/RLHF tuned):

```bash
# Install huggingface_hub if not in container
pip install huggingface_hub

# Download the base BF16 checkpoint
huggingface-cli download nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-Base-BF16 \
  --local-dir /checkpoints/nemotron3-super-120b-base-bf16

# Alternatively, download the post-trained (SFT+RL) BF16 version:
# huggingface-cli download nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-BF16 \
#   --local-dir /checkpoints/nemotron3-super-120b-bf16
```

### Convert HuggingFace checkpoint to NeMo format

NeMo pruning scripts require NeMo-format checkpoints. Use NeMo's import utility:

```python
# convert_checkpoint.py
from nemo.collections import llm

# Import the HuggingFace checkpoint into NeMo format
llm.import_ckpt(
    model=llm.GPTConfig(),  # generic GPT config — NeMo infers architecture from checkpoint
    source="hf://nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-Base-BF16",
    output_path="/checkpoints/nemotron3-super-nemo/"
)
```

```bash
python convert_checkpoint.py
```

> **Important:** Because Nemotron 3 Super uses a custom hybrid architecture (Mamba+MoE+Attention), the standard `llm.import_ckpt` may require architecture-specific handling. Check the [Megatron-Bridge super-v3 branch](https://github.com/NVIDIA-NeMo/Megatron-Bridge/tree/super-v3) for conversion scripts specific to this model. The Nemotron recipe CLI handles this automatically:
> ```bash
> git clone https://github.com/NVIDIA-NeMo/Megatron-Bridge.git
> cd Megatron-Bridge && git checkout super-v3
> ```

---

## 5. Prepare Training Data

Continued pretraining after pruning requires tokenized data in Megatron's binary indexed format.

### Step 5a: Prepare raw data

Create a JSONL file with one JSON object per line:

```bash
# Example: download WikiText-103 as a starter dataset
wget https://s3.amazonaws.com/research.metamind.io/wikitext/wikitext-103-raw-v1.zip
unzip wikitext-103-raw-v1.zip

# Convert to JSONL format
python -c "
import json
with open('wikitext-103-raw/wiki.train.raw', 'r') as f:
    with open('/data/wiki_train.jsonl', 'w') as out:
        for line in f:
            line = line.strip()
            if line and not line.startswith('='):
                out.write(json.dumps({'text': line}) + '\n')
print('Done: /data/wiki_train.jsonl')
"
```

### Step 5b: Tokenize data for Megatron

```bash
# Tokenize using the model's tokenizer
# For Nemotron 3 Super, use the HuggingFace tokenizer from the checkpoint
python /opt/NeMo/scripts/nlp_language_modeling/preprocess_data_for_megatron.py \
    --input=/data/wiki_train.jsonl \
    --json-keys=text \
    --tokenizer-library=huggingface \
    --tokenizer-type=nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-Base-BF16 \
    --dataset-impl=mmap \
    --output-prefix=/data/tokenized/wiki_train \
    --append-eod \
    --workers=32
```

This produces `/data/tokenized/wiki_train_text_document.bin` and `.idx` files.

> **For production:** Use a much larger dataset (e.g., RedPajama, SlimPajama, or a custom corpus). WikiText-103 is tiny and used here only to demonstrate the pipeline.

---

## 6. Pruning

NeMo supports three pruning strategies, all based on the Minitron approach. Choose based on your target model size and accuracy requirements.

### Strategy A: Depth Pruning (Drop Layers)

Remove entire layers based on the Block Influence metric (cosine similarity of hidden states before/after each layer — layers with lowest influence are dropped).

```bash
# Depth pruning: remove layers to reduce from 88 → 66 layers (~25% reduction)
torchrun --nproc_per_node 8 /opt/NeMo/scripts/llm/gpt_prune.py \
    --devices 8 \
    --tp_size 1 \
    --pp_size 8 \
    --restore_path /checkpoints/nemotron3-super-nemo/ \
    --seq_length 8192 \
    --data_paths 1.0 /data/tokenized/wiki_train_text_document \
    --index_mapping_dir /data/index_mapping/ \
    --target_num_layers 66 \
    --save_path /checkpoints/nemotron3-super-depth-pruned
```

Or manually specify which layers to drop (layer indices start from 1):

```bash
# Drop specific layers (example: remove layers 30-51, the middle 22 layers)
torchrun --nproc_per_node 8 /opt/NeMo/scripts/llm/gpt_prune.py \
    --devices 8 \
    --tp_size 8 \
    --pp_size 1 \
    --restore_path /checkpoints/nemotron3-super-nemo/ \
    --drop_layers 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 \
    --save_path /checkpoints/nemotron3-super-depth-pruned
```

### Strategy B: Width Pruning (Reduce Dimensions)

Trim hidden size, FFN size, attention heads, and query groups based on activation-based importance scores.

```bash
# Width pruning: reduce model dimensions
# Values must be multiples of 64
torchrun --nproc_per_node 8 /opt/NeMo/scripts/llm/gpt_prune.py \
    --devices 8 \
    --tp_size 1 \
    --pp_size 8 \
    --restore_path /checkpoints/nemotron3-super-nemo/ \
    --seq_length 8192 \
    --data_paths 1.0 /data/tokenized/wiki_train_text_document \
    --index_mapping_dir /data/index_mapping/ \
    --target_ffn_hidden_size 2048 \
    --target_hidden_size 3072 \
    --target_num_attention_heads 24 \
    --target_num_query_groups 2 \
    --save_path /checkpoints/nemotron3-super-width-pruned
```

### Strategy C: Combined Depth + Width Pruning

Apply both strategies simultaneously for maximum compression.

```bash
# Combined: drop layers AND reduce dimensions
torchrun --nproc_per_node 8 /opt/NeMo/scripts/llm/gpt_prune.py \
    --devices 8 \
    --tp_size 1 \
    --pp_size 8 \
    --restore_path /checkpoints/nemotron3-super-nemo/ \
    --seq_length 8192 \
    --data_paths 1.0 /data/tokenized/wiki_train_text_document \
    --index_mapping_dir /data/index_mapping/ \
    --target_num_layers 66 \
    --target_ffn_hidden_size 2048 \
    --target_hidden_size 3072 \
    --target_num_attention_heads 24 \
    --target_num_query_groups 2 \
    --save_path /checkpoints/nemotron3-super-combined-pruned
```

### Using NeMo-Run Python API for Pruning

```python
# prune_nemotron.py
import nemo_run as run
from nemo.collections import llm
from nemo.collections.llm.modelopt.recipes import prune_recipe

recipe = prune_recipe(
    nemo_checkpoint="/checkpoints/nemotron3-super-nemo/",
    save_path="/checkpoints/nemotron3-super-pruned/",
)

recipe.devices = 8
recipe.pp_size = 8
recipe.tp_size = 1  # must be 1 for width pruning

recipe.data = run.Config(
    llm.PreTrainingDataModule,
    paths=["1.0", "/data/tokenized/wiki_train_text_document"],
    seq_length=8192,
    micro_batch_size=1,
    global_batch_size=1,
)

# Depth pruning
recipe.pruning_config.target_num_layers = 66

# Width pruning (optional, combine with depth)
recipe.pruning_config.target_ffn_hidden_size = 2048
recipe.pruning_config.target_hidden_size = 3072
recipe.pruning_config.target_num_attention_heads = 24
recipe.pruning_config.target_num_query_groups = 2

run.run(recipe)
```

### Pruning Tips

| Tip | Details |
|---|---|
| `--tp_size` must be 1 | Required for width pruning and combined pruning |
| Multiples of 64 | `--target_ffn_hidden_size` and `--target_hidden_size` must be multiples of 64 |
| Calibration samples | Default is 1024 forward passes. Use `--num_train_samples 512` to speed up at the cost of slightly lower quality |
| Mock data for testing | Omit `--data_paths` and `--index_mapping_dir` to use random data — useful for pipeline testing |
| Memory | Pruning Llama3.1 8B uses ~32GB on 1x H100. For a 120B model, 8x H100s with PP=8 are the minimum |
| Legacy checkpoints | Add `--legacy_ckpt` if you see "Missing key" errors from older TransformerEngine checkpoints |

---

## 7. Continued Pretraining

After pruning, the model's weights and biases are disrupted. Continued pretraining retrains the pruned model on a dataset to restore accuracy. This is the critical step that "adjusts weights and biases" as you mentioned.

### Option A: NeMo 2.0 Python API (Recommended)

```python
# continued_pretrain.py
import torch
from nemo import lightning as nl
from nemo.collections import llm
from megatron.core.optimizer import OptimizerConfig

# ============================================================
# 1. Configure the pruned model architecture
# ============================================================
# These values must match the pruned checkpoint's architecture.
# Adjust based on your pruning choices.
gpt_config = llm.GPTConfig(
    num_layers=66,           # after depth pruning from 88
    hidden_size=3072,        # after width pruning from 4096
    ffn_hidden_size=2048,    # after width pruning
    num_attention_heads=24,  # after width pruning from 32
    num_query_groups=2,      # GQA groups
    seq_length=8192,
    hidden_dropout=0.0,      # Nemotron family uses no dropout
    attention_dropout=0.0,
    layernorm_epsilon=1e-5,
    make_vocab_size_divisible_by=128,
)

# ============================================================
# 2. Set up tokenizer and data
# ============================================================
data = llm.PreTrainingDataModule(
    paths={
        "train": [1.0, "/data/tokenized/wiki_train_text_document"],
        "validation": "/data/tokenized/wiki_valid_text_document",
    },
    global_batch_size=256,       # adjust based on your GPU count
    micro_batch_size=1,          # per-GPU batch size
    num_workers=8,
    pin_memory=True,
    seq_length=8192,
)

model = llm.GPTModel(gpt_config, tokenizer=data.tokenizer)

# ============================================================
# 3. Distributed training strategy
# ============================================================
strategy = nl.MegatronStrategy(
    tensor_model_parallel_size=4,
    pipeline_model_parallel_size=1,
    virtual_pipeline_model_parallel_size=None,
    context_parallel_size=1,
    sequence_parallel=True,
    expert_model_parallel_size=1,
)

# ============================================================
# 4. Optimizer — use lower LR for continued pretraining
# ============================================================
optim = nl.MegatronOptimizerModule(
    config=OptimizerConfig(
        optimizer="adam",
        lr=1e-4,                     # lower than initial pretraining (4.5e-4)
        min_lr=1e-6,
        weight_decay=0.1,
        adam_beta1=0.9,
        adam_beta2=0.95,
        use_distributed_optimizer=True,
    ),
    lr_scheduler=nl.lr_scheduler.CosineAnnealingScheduler(
        warmup_steps=200,
        constant_steps=0,
        min_lr=1e-6,
    ),
)

# ============================================================
# 5. Trainer
# ============================================================
trainer = nl.Trainer(
    num_nodes=1,             # scale up for production
    devices=8,
    accelerator="gpu",
    strategy=strategy,
    plugins=nl.MegatronMixedPrecision(precision="bf16-mixed"),
    max_steps=10000,         # adjust based on dataset size and desired recovery
    log_every_n_steps=10,
    val_check_interval=500,
    limit_val_batches=50,
    accumulate_grad_batches=1,
    gradient_clip_val=1.0,
)

# ============================================================
# 6. Logger and Checkpointing
# ============================================================
nemo_logger = nl.NeMoLogger(
    log_dir="/checkpoints/continued_pretrain_logs"
)

# ============================================================
# 7. Resume from pruned checkpoint
# ============================================================
resume = llm.default_resume()
resume.resume_from_path = "/checkpoints/nemotron3-super-combined-pruned"

# ============================================================
# 8. Launch training
# ============================================================
llm.train(
    model=model,
    data=data,
    trainer=trainer,
    log=nemo_logger,
    tokenizer="hf",  # or specify path to tokenizer
    resume=resume,
    optim=optim,
)
```

Launch:

```bash
# Inside the NeMo container
torchrun --nproc_per_node 8 continued_pretrain.py
```

### Option B: NeMo 1.0 YAML-based approach

```bash
# Using megatron_gpt_pretraining.py with restore_from_path
python /opt/NeMo/examples/nlp/language_modeling/megatron_gpt_pretraining.py \
    model.restore_from_path=/checkpoints/nemotron3-super-combined-pruned/model.nemo \
    model.tensor_model_parallel_size=4 \
    model.pipeline_model_parallel_size=1 \
    model.micro_batch_size=1 \
    model.global_batch_size=256 \
    model.data.data_prefix=[1.0,/data/tokenized/wiki_train_text_document] \
    model.data.seq_length=8192 \
    model.optim.name=fused_adam \
    model.optim.lr=1e-4 \
    model.optim.weight_decay=0.1 \
    model.optim.betas=[0.9,0.95] \
    model.optim.sched.name=CosineAnnealing \
    model.optim.sched.warmup_steps=200 \
    model.optim.sched.min_lr=1e-6 \
    trainer.devices=8 \
    trainer.num_nodes=1 \
    trainer.max_steps=10000 \
    trainer.precision=bf16 \
    trainer.val_check_interval=500 \
    trainer.gradient_clip_val=1.0 \
    exp_manager.exp_dir=/checkpoints/continued_pretrain_logs \
    exp_manager.checkpoint_callback_params.save_top_k=3
```

### Option C: NeMo CLI (Simplest)

```bash
nemo llm pretrain \
    --factory gpt \
    resume.resume_from_path="/checkpoints/nemotron3-super-combined-pruned" \
    model.config.num_layers=66 \
    model.config.hidden_size=3072 \
    model.config.seq_length=8192 \
    data.seq_length=8192 \
    trainer.max_steps=10000
```

### Continued Pretraining Hyperparameter Guidelines

| Parameter | Recommendation | Rationale |
|---|---|---|
| Learning rate | 1e-4 to 5e-5 | Lower than initial pretraining (4.5e-4) to avoid catastrophic forgetting |
| LR schedule | Cosine annealing with warmup | Standard for continued pretraining |
| Warmup steps | 100-500 | Short warmup since weights are already initialized |
| Tokens | 50B-100B+ | Minitron paper shows continued pretraining with ~94B tokens recovers most accuracy |
| Batch size | 256-1024 sequences | Match original pretraining or scale down proportionally |
| Weight decay | 0.1 | Same as original pretraining |
| Precision | BF16-mixed | Matches original training precision |

---

## 8. Knowledge Distillation (Optional)

For better accuracy recovery, use knowledge distillation where the original unpruned model acts as teacher and the pruned model as student. This typically outperforms simple continued pretraining.

```bash
# Knowledge distillation: teacher (original) → student (pruned)
TEACHER_CKPT="/checkpoints/nemotron3-super-nemo/model.nemo"
STUDENT_CKPT="/checkpoints/nemotron3-super-combined-pruned/model.nemo"
TOKENIZER="/checkpoints/nemotron3-super-120b-base-bf16/tokenizer.model"
DATA_PATHS="[1.0,/data/tokenized/wiki_train_text_document]"
FINAL_SAVE="/checkpoints/nemotron3-super-distilled/final.nemo"
TP=4

torchrun --nproc_per_node=$TP \
    /opt/NeMo/examples/nlp/language_modeling/megatron_gpt_distillation.py \
    model.restore_from_path=$STUDENT_CKPT \
    model.kd_teacher_restore_from_path=$TEACHER_CKPT \
    model.tensor_model_parallel_size=$TP \
    model.tokenizer.model=$TOKENIZER \
    model.data.data_prefix=$DATA_PATHS \
    model.data.seq_length=8192 \
    model.micro_batch_size=1 \
    model.global_batch_size=128 \
    model.optim.name=fused_adam \
    model.optim.lr=5e-5 \
    model.optim.weight_decay=0.1 \
    model.nemo_path=$FINAL_SAVE \
    trainer.precision=bf16 \
    trainer.devices=$TP \
    trainer.num_nodes=1 \
    trainer.max_steps=10000 \
    trainer.val_check_interval=500
```

> **Note:** Knowledge distillation requires enough GPU memory to hold BOTH teacher and student models simultaneously. For a 120B teacher + pruned student, this requires significantly more GPUs than continued pretraining alone. Pipeline parallelism is not yet supported for distillation.

---

## 9. Validation

### Validate the pruned model (sanity check before training)

```bash
python /opt/NeMo/examples/nlp/language_modeling/megatron_gpt_pretraining.py \
    model.restore_from_path=/checkpoints/nemotron3-super-combined-pruned/model.nemo \
    model.skip_train=True \
    model.data.data_prefix=[1.0,/data/tokenized/wiki_valid_text_document] \
    model.data.seq_length=8192 \
    trainer.devices=8 \
    trainer.precision=bf16
```

### Evaluate with lm-evaluation-harness

```bash
pip install lm-eval

# Export to HuggingFace format first, then evaluate
python -m lm_eval \
    --model hf \
    --model_args pretrained=/checkpoints/nemotron3-super-retrained-hf/ \
    --tasks mmlu,gsm8k,hellaswag,arc_challenge \
    --batch_size auto \
    --output_path /checkpoints/eval_results/
```

---

## 10. Full End-to-End Script

A complete `run_pruning_pipeline.sh` that runs everything sequentially:

```bash
#!/bin/bash
set -euo pipefail

# ============================================================
# Configuration
# ============================================================
export CONTAINER="nvcr.io/nvidia/nemo:26.02"
export WORKSPACE="/path/to/your/workspace"
export DATA_DIR="/path/to/your/data"
export CKPT_DIR="/path/to/your/checkpoints"
export NUM_GPUS=8
export NUM_NODES=1

# Pruning targets
export TARGET_NUM_LAYERS=66
export TARGET_HIDDEN_SIZE=3072
export TARGET_FFN_HIDDEN_SIZE=2048
export TARGET_NUM_ATTENTION_HEADS=24
export TARGET_NUM_QUERY_GROUPS=2

# Training hyperparameters
export LR=1e-4
export MIN_LR=1e-6
export MAX_STEPS=10000
export WARMUP_STEPS=200
export GBS=256
export MBS=1
export SEQ_LENGTH=8192

# ============================================================
# Step 0: Pull container
# ============================================================
echo "=== Pulling NeMo container ==="
docker pull ${CONTAINER}

# ============================================================
# Step 1: Download checkpoint
# ============================================================
echo "=== Downloading Nemotron 3 Super 120B Base BF16 ==="
docker run --gpus all --ipc=host \
    -v ${CKPT_DIR}:/checkpoints \
    ${CONTAINER} bash -c "
    pip install huggingface_hub &&
    huggingface-cli download nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-Base-BF16 \
        --local-dir /checkpoints/nemotron3-super-base-bf16
"

# ============================================================
# Step 2: Prepare data (example with WikiText-103)
# ============================================================
echo "=== Preparing training data ==="
docker run --gpus all --ipc=host \
    -v ${DATA_DIR}:/data \
    -v ${CKPT_DIR}:/checkpoints \
    ${CONTAINER} bash -c "
    cd /data &&
    wget -q https://s3.amazonaws.com/research.metamind.io/wikitext/wikitext-103-raw-v1.zip &&
    unzip -o wikitext-103-raw-v1.zip &&
    python -c \"
import json
with open('wikitext-103-raw/wiki.train.raw') as f:
    with open('wiki_train.jsonl', 'w') as out:
        for line in f:
            line = line.strip()
            if line and not line.startswith('='):
                out.write(json.dumps({'text': line}) + '\n')
\" &&
    python /opt/NeMo/scripts/nlp_language_modeling/preprocess_data_for_megatron.py \
        --input=/data/wiki_train.jsonl \
        --json-keys=text \
        --tokenizer-library=huggingface \
        --tokenizer-type=nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-Base-BF16 \
        --dataset-impl=mmap \
        --output-prefix=/data/tokenized/wiki_train \
        --append-eod \
        --workers=32
"

# ============================================================
# Step 3: Convert checkpoint to NeMo format
# ============================================================
echo "=== Converting checkpoint to NeMo format ==="
# (This step may require model-specific conversion scripts from Megatron-Bridge)
# See: https://github.com/NVIDIA-NeMo/Megatron-Bridge/tree/super-v3

# ============================================================
# Step 4: Prune the model (combined depth + width)
# ============================================================
echo "=== Pruning model ==="
docker run --gpus all --ipc=host --ulimit memlock=-1 \
    -v ${DATA_DIR}:/data \
    -v ${CKPT_DIR}:/checkpoints \
    ${CONTAINER} bash -c "
    torchrun --nproc_per_node ${NUM_GPUS} /opt/NeMo/scripts/llm/gpt_prune.py \
        --devices ${NUM_GPUS} \
        --tp_size 1 \
        --pp_size ${NUM_GPUS} \
        --restore_path /checkpoints/nemotron3-super-nemo/ \
        --seq_length ${SEQ_LENGTH} \
        --data_paths 1.0 /data/tokenized/wiki_train_text_document \
        --index_mapping_dir /data/index_mapping/ \
        --target_num_layers ${TARGET_NUM_LAYERS} \
        --target_ffn_hidden_size ${TARGET_FFN_HIDDEN_SIZE} \
        --target_hidden_size ${TARGET_HIDDEN_SIZE} \
        --target_num_attention_heads ${TARGET_NUM_ATTENTION_HEADS} \
        --target_num_query_groups ${TARGET_NUM_QUERY_GROUPS} \
        --save_path /checkpoints/nemotron3-pruned
"

# ============================================================
# Step 5: Continued pretraining to recover accuracy
# ============================================================
echo "=== Continued pretraining ==="
docker run --gpus all --ipc=host --ulimit memlock=-1 \
    -v ${DATA_DIR}:/data \
    -v ${CKPT_DIR}:/checkpoints \
    -v ${WORKSPACE}:/workspace \
    ${CONTAINER} bash -c "
    python /opt/NeMo/examples/nlp/language_modeling/megatron_gpt_pretraining.py \
        model.restore_from_path=/checkpoints/nemotron3-pruned/model.nemo \
        model.tensor_model_parallel_size=4 \
        model.pipeline_model_parallel_size=1 \
        model.micro_batch_size=${MBS} \
        model.global_batch_size=${GBS} \
        model.data.data_prefix=[1.0,/data/tokenized/wiki_train_text_document] \
        model.data.seq_length=${SEQ_LENGTH} \
        model.optim.name=fused_adam \
        model.optim.lr=${LR} \
        model.optim.weight_decay=0.1 \
        'model.optim.betas=[0.9,0.95]' \
        model.optim.sched.name=CosineAnnealing \
        model.optim.sched.warmup_steps=${WARMUP_STEPS} \
        model.optim.sched.min_lr=${MIN_LR} \
        trainer.devices=${NUM_GPUS} \
        trainer.num_nodes=${NUM_NODES} \
        trainer.max_steps=${MAX_STEPS} \
        trainer.precision=bf16 \
        trainer.val_check_interval=500 \
        trainer.gradient_clip_val=1.0 \
        exp_manager.exp_dir=/checkpoints/continued_pretrain_logs \
        exp_manager.checkpoint_callback_params.save_top_k=3
"

echo "=== Pipeline complete! ==="
echo "Pruned + retrained model at: /checkpoints/continued_pretrain_logs/"
```

---

## Key References

| Resource | URL |
|---|---|
| Nemotron 3 Super Training Recipe | https://docs.nvidia.com/nemotron/nightly/nemotron/super3/README.html |
| NeMo Pruning Documentation | https://docs.nvidia.com/nemo-framework/user-guide/latest/model-optimization/pruning/pruning.html |
| Minitron Paper (Pruning + Distillation) | https://arxiv.org/abs/2407.14679 |
| NeMo Framework Container | https://catalog.ngc.nvidia.com/orgs/nvidia/containers/nemo |
| HuggingFace Model Card | https://huggingface.co/nvidia/NVIDIA-Nemotron-3-Super-120B-A12B-Base-BF16 |
| Megatron-Bridge (super-v3 branch) | https://github.com/NVIDIA-NeMo/Megatron-Bridge/tree/super-v3 |
| NeMo 2.0 Pretraining Migration Guide | https://docs.nvidia.com/nemo-framework/user-guide/25.09/nemo-2.0/migration/pretraining.html |
| Knowledge Distillation in NeMo | https://docs.nvidia.com/nemo-framework/user-guide/24.07/model-optimization/distillation/distillation.html |
