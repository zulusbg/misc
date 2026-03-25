"""
Prune Nemotron 3 Super 120B using NeMo-Run Python API.

This script performs combined depth + width pruning on the model
using the Minitron approach (Block Influence metric for depth,
activation-based importance for width).

Requirements:
  - Run inside nvcr.io/nvidia/nemo:26.02 container
  - 8x H100-80GB or A100-80GB GPUs minimum
  - NeMo checkpoint at CHECKPOINT_PATH
  - Tokenized data at DATA_PATH (or omit for mock data testing)

Usage:
  torchrun --nproc_per_node 8 01_prune_nemotron.py
"""

import argparse

import nemo_run as run
from nemo.collections import llm
from nemo.collections.llm.modelopt.recipes import prune_recipe


def parse_args():
    parser = argparse.ArgumentParser(description="Prune Nemotron 3 Super 120B")

    parser.add_argument(
        "--checkpoint_path",
        type=str,
        default="/checkpoints/nemotron3-super-nemo/",
        help="Path to the NeMo-format checkpoint to prune",
    )
    parser.add_argument(
        "--save_path",
        type=str,
        default="/checkpoints/nemotron3-super-pruned/",
        help="Path to save the pruned checkpoint",
    )
    parser.add_argument(
        "--data_path",
        type=str,
        default=None,
        help="Path to tokenized data prefix (omit for mock data)",
    )
    parser.add_argument("--devices", type=int, default=8)
    parser.add_argument("--pp_size", type=int, default=8)
    parser.add_argument("--seq_length", type=int, default=8192)
    parser.add_argument("--num_calibration_samples", type=int, default=1024)

    # Pruning targets
    parser.add_argument("--target_num_layers", type=int, default=66,
                        help="Target number of layers (original: 88)")
    parser.add_argument("--target_hidden_size", type=int, default=3072,
                        help="Target hidden size, must be multiple of 64 (original: 4096)")
    parser.add_argument("--target_ffn_hidden_size", type=int, default=2048,
                        help="Target FFN hidden size, must be multiple of 64")
    parser.add_argument("--target_num_attention_heads", type=int, default=24,
                        help="Target number of attention heads (original: 32)")
    parser.add_argument("--target_num_query_groups", type=int, default=2,
                        help="Target number of GQA query groups (original: 2)")

    return parser.parse_args()


def main():
    args = parse_args()

    recipe = prune_recipe(
        nemo_checkpoint=args.checkpoint_path,
        save_path=args.save_path,
    )

    recipe.devices = args.devices
    recipe.pp_size = args.pp_size
    recipe.tp_size = 1  # must be 1 for width pruning

    if args.data_path:
        recipe.data = run.Config(
            llm.PreTrainingDataModule,
            paths=["1.0", args.data_path],
            seq_length=args.seq_length,
            micro_batch_size=1,
            global_batch_size=1,
        )

    # Depth pruning
    recipe.pruning_config.target_num_layers = args.target_num_layers

    # Width pruning
    recipe.pruning_config.target_ffn_hidden_size = args.target_ffn_hidden_size
    recipe.pruning_config.target_hidden_size = args.target_hidden_size
    recipe.pruning_config.target_num_attention_heads = args.target_num_attention_heads
    recipe.pruning_config.target_num_query_groups = args.target_num_query_groups

    print(f"Pruning {args.checkpoint_path}")
    print(f"  Target layers: {args.target_num_layers}")
    print(f"  Target hidden: {args.target_hidden_size}")
    print(f"  Target FFN: {args.target_ffn_hidden_size}")
    print(f"  Target heads: {args.target_num_attention_heads}")
    print(f"  Saving to: {args.save_path}")

    run.run(recipe)
    print("Pruning complete!")


if __name__ == "__main__":
    main()
