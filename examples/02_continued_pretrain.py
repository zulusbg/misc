"""
Continued pretraining for a pruned Nemotron 3 Super model.

After pruning, weights and biases are disrupted. This script runs
continued pretraining to adjust them and recover model accuracy.

Requirements:
  - Run inside nvcr.io/nvidia/nemo:26.02 container
  - 8x H100-80GB or A100-80GB GPUs minimum
  - Pruned NeMo checkpoint at PRUNED_CHECKPOINT_PATH
  - Tokenized training data at DATA_PATH

Usage:
  torchrun --nproc_per_node 8 02_continued_pretrain.py
"""

import argparse

from nemo import lightning as nl
from nemo.collections import llm
from megatron.core.optimizer import OptimizerConfig


def parse_args():
    parser = argparse.ArgumentParser(
        description="Continued pretraining after pruning"
    )

    parser.add_argument(
        "--pruned_checkpoint",
        type=str,
        default="/checkpoints/nemotron3-super-pruned/",
        help="Path to the pruned NeMo checkpoint",
    )
    parser.add_argument(
        "--train_data_path",
        type=str,
        required=True,
        help="Path to tokenized training data prefix",
    )
    parser.add_argument(
        "--valid_data_path",
        type=str,
        default=None,
        help="Path to tokenized validation data prefix (optional)",
    )
    parser.add_argument(
        "--log_dir",
        type=str,
        default="/checkpoints/continued_pretrain_logs",
        help="Directory for logs and checkpoints",
    )

    # Architecture (must match pruned model)
    parser.add_argument("--num_layers", type=int, default=66)
    parser.add_argument("--hidden_size", type=int, default=3072)
    parser.add_argument("--ffn_hidden_size", type=int, default=2048)
    parser.add_argument("--num_attention_heads", type=int, default=24)
    parser.add_argument("--num_query_groups", type=int, default=2)
    parser.add_argument("--seq_length", type=int, default=8192)

    # Training
    parser.add_argument("--devices", type=int, default=8)
    parser.add_argument("--num_nodes", type=int, default=1)
    parser.add_argument("--tp_size", type=int, default=4)
    parser.add_argument("--pp_size", type=int, default=1)
    parser.add_argument("--ep_size", type=int, default=1)
    parser.add_argument("--max_steps", type=int, default=10000)
    parser.add_argument("--global_batch_size", type=int, default=256)
    parser.add_argument("--micro_batch_size", type=int, default=1)
    parser.add_argument("--lr", type=float, default=1e-4)
    parser.add_argument("--min_lr", type=float, default=1e-6)
    parser.add_argument("--warmup_steps", type=int, default=200)
    parser.add_argument("--weight_decay", type=float, default=0.1)
    parser.add_argument("--gradient_clip_val", type=float, default=1.0)

    return parser.parse_args()


def main():
    args = parse_args()

    # ---- Model config (must match pruned architecture) ----
    gpt_config = llm.GPTConfig(
        num_layers=args.num_layers,
        hidden_size=args.hidden_size,
        ffn_hidden_size=args.ffn_hidden_size,
        num_attention_heads=args.num_attention_heads,
        num_query_groups=args.num_query_groups,
        seq_length=args.seq_length,
        hidden_dropout=0.0,
        attention_dropout=0.0,
        layernorm_epsilon=1e-5,
        make_vocab_size_divisible_by=128,
    )

    # ---- Data ----
    paths_config = {"train": [1.0, args.train_data_path]}
    if args.valid_data_path:
        paths_config["validation"] = args.valid_data_path

    data = llm.PreTrainingDataModule(
        paths=paths_config,
        global_batch_size=args.global_batch_size,
        micro_batch_size=args.micro_batch_size,
        num_workers=8,
        pin_memory=True,
        seq_length=args.seq_length,
    )

    model = llm.GPTModel(gpt_config, tokenizer=data.tokenizer)

    # ---- Strategy ----
    strategy = nl.MegatronStrategy(
        tensor_model_parallel_size=args.tp_size,
        pipeline_model_parallel_size=args.pp_size,
        virtual_pipeline_model_parallel_size=None,
        context_parallel_size=1,
        sequence_parallel=True,
        expert_model_parallel_size=args.ep_size,
    )

    # ---- Optimizer ----
    optim = nl.MegatronOptimizerModule(
        config=OptimizerConfig(
            optimizer="adam",
            lr=args.lr,
            min_lr=args.min_lr,
            weight_decay=args.weight_decay,
            adam_beta1=0.9,
            adam_beta2=0.95,
            use_distributed_optimizer=True,
        ),
        lr_scheduler=nl.lr_scheduler.CosineAnnealingScheduler(
            warmup_steps=args.warmup_steps,
            constant_steps=0,
            min_lr=args.min_lr,
        ),
    )

    # ---- Trainer ----
    trainer = nl.Trainer(
        num_nodes=args.num_nodes,
        devices=args.devices,
        accelerator="gpu",
        strategy=strategy,
        plugins=nl.MegatronMixedPrecision(precision="bf16-mixed"),
        max_steps=args.max_steps,
        log_every_n_steps=10,
        val_check_interval=500,
        limit_val_batches=50,
        accumulate_grad_batches=1,
        gradient_clip_val=args.gradient_clip_val,
    )

    nemo_logger = nl.NeMoLogger(log_dir=args.log_dir)

    # ---- Resume from pruned checkpoint ----
    resume = llm.default_resume()
    resume.resume_from_path = args.pruned_checkpoint

    print(f"Starting continued pretraining from: {args.pruned_checkpoint}")
    print(f"  Architecture: {args.num_layers}L / {args.hidden_size}H / "
          f"{args.ffn_hidden_size}FFN / {args.num_attention_heads}heads")
    print(f"  LR: {args.lr} → {args.min_lr} over {args.max_steps} steps")
    print(f"  Global batch size: {args.global_batch_size}")
    print(f"  Parallelism: TP={args.tp_size}, PP={args.pp_size}, EP={args.ep_size}")

    llm.train(
        model=model,
        data=data,
        trainer=trainer,
        log=nemo_logger,
        tokenizer="hf",
        resume=resume,
        optim=optim,
    )

    print(f"Continued pretraining complete! Checkpoints at: {args.log_dir}")


if __name__ == "__main__":
    main()
