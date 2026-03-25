#!/bin/bash
# ============================================================
# Knowledge Distillation: Teacher (original) → Student (pruned)
#
# This is optional but recommended for best accuracy recovery.
# The original unpruned model serves as teacher, transferring
# knowledge to the pruned student via logits-based KL-divergence.
#
# WARNING: Requires enough GPU memory for BOTH models simultaneously.
# For a 120B teacher + pruned student, use 8x H100-80GB minimum.
#
# Run inside: nvcr.io/nvidia/nemo:26.02
# ============================================================

set -euo pipefail

# --- Configuration ---
TEACHER_CKPT="/checkpoints/nemotron3-super-nemo/model.nemo"
STUDENT_CKPT="/checkpoints/nemotron3-super-pruned/model.nemo"
TOKENIZER="/checkpoints/nemotron3-super-base-bf16/tokenizer.model"
DATA_PATHS="[1.0,/data/tokenized/wiki_train_text_document]"
FINAL_SAVE="/checkpoints/nemotron3-distilled/final.nemo"

NUM_GPUS=8
TP=4
SEQ_LENGTH=8192
GBS=128
MBS=1
MAX_STEPS=10000
LR=5e-5
MIN_LR=1e-6
WARMUP=200

echo "=== Knowledge Distillation ==="
echo "Teacher: ${TEACHER_CKPT}"
echo "Student: ${STUDENT_CKPT}"
echo "GPUs: ${NUM_GPUS}, TP: ${TP}"
echo "Steps: ${MAX_STEPS}, LR: ${LR}"

torchrun --nproc_per_node=${NUM_GPUS} \
    /opt/NeMo/examples/nlp/language_modeling/megatron_gpt_distillation.py \
    model.restore_from_path=${STUDENT_CKPT} \
    model.kd_teacher_restore_from_path=${TEACHER_CKPT} \
    model.tensor_model_parallel_size=${TP} \
    model.tokenizer.model=${TOKENIZER} \
    model.data.data_prefix=${DATA_PATHS} \
    model.data.seq_length=${SEQ_LENGTH} \
    model.micro_batch_size=${MBS} \
    model.global_batch_size=${GBS} \
    model.optim.name=fused_adam \
    model.optim.lr=${LR} \
    model.optim.weight_decay=0.1 \
    "model.optim.betas=[0.9,0.95]" \
    model.optim.sched.name=CosineAnnealing \
    model.optim.sched.warmup_steps=${WARMUP} \
    model.optim.sched.min_lr=${MIN_LR} \
    model.nemo_path=${FINAL_SAVE} \
    trainer.precision=bf16 \
    trainer.devices=${NUM_GPUS} \
    trainer.num_nodes=1 \
    trainer.max_steps=${MAX_STEPS} \
    trainer.val_check_interval=500 \
    trainer.gradient_clip_val=1.0 \
    exp_manager.exp_dir=/checkpoints/distillation_logs \
    exp_manager.checkpoint_callback_params.save_top_k=3

echo "=== Distillation complete! ==="
echo "Final model: ${FINAL_SAVE}"
