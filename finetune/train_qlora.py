"""
QLoRA fine-tune on Kaggle (P100/T4), using Unsloth for speed and
memory efficiency. Run this on top of training_data.jsonl built by
build_training_data.py.

On Kaggle:
    1. Enable GPU + internet in notebook settings
    2. pip install unsloth
    3. Upload/generate training_data.jsonl in /kaggle/working/
    4. Run this script

Checkpointing matters on Kaggle — sessions can end or disconnect.
This script saves after every epoch, not just at the end.
"""

import json
from pathlib import Path

from unsloth import FastLanguageModel
from datasets import Dataset
from trl import SFTTrainer
from transformers import TrainingArguments

MODEL_NAME = "fdtn-ai/Foundation-Sec-8B-Reasoning"  # Cisco's security-tuned Llama 3.1 8B base
# Unsloth quantizes this to 4-bit at load time (load_in_4bit=True below) —
# no pre-made bnb-4bit mirror exists for this model, so we load it directly.
# Fallback if this gives you trouble: "unsloth/Qwen2.5-7B-Instruct-bnb-4bit"
# (general-purpose, has a ready-made 4-bit mirror, no security pretraining).
DATA_FILE = Path("/kaggle/working/training_data.jsonl")
OUTPUT_DIR = Path("/kaggle/working/lora_adapter")
MAX_SEQ_LENGTH = 1024


def load_dataset(path: Path, tokenizer) -> Dataset:
    """
    Uses the tokenizer's own chat template rather than a hardcoded one.
    This matters: hardcoding ChatML tags (<|im_start|>/<|im_end|>) works
    for Qwen but is the WRONG format for Llama-based models like
    Foundation-Sec-8B-Reasoning, which expects its own template. Using
    tokenizer.apply_chat_template() gets this right automatically,
    whichever model you point MODEL_NAME at.
    """
    records = []
    with open(path) as f:
        for line in f:
            records.append(json.loads(line))

    def format_example(r):
        messages = [
            {"role": "user", "content": r["instruction"]},
            {"role": "assistant", "content": r["output"]},
        ]
        text = tokenizer.apply_chat_template(messages, tokenize=False)
        return {"text": text}

    return Dataset.from_list([format_example(r) for r in records])


def main():
    print("Loading base model (4-bit)...")
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=MODEL_NAME,
        max_seq_length=MAX_SEQ_LENGTH,
        load_in_4bit=True,
    )

    print("Attaching LoRA adapters...")
    model = FastLanguageModel.get_peft_model(
        model,
        r=16,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_alpha=16,
        lora_dropout=0,
        bias="none",
        use_gradient_checkpointing="unsloth",
    )

    print("Loading dataset...")
    dataset = load_dataset(DATA_FILE, tokenizer)
    print(f"{len(dataset)} training examples")

    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=dataset,
        dataset_text_field="text",
        max_seq_length=MAX_SEQ_LENGTH,
        args=TrainingArguments(
            per_device_train_batch_size=2,
            gradient_accumulation_steps=4,
            num_train_epochs=2,
            learning_rate=2e-4,
            fp16=True,
            logging_steps=10,
            save_strategy="epoch",       # checkpoint every epoch — don't lose progress
            output_dir=str(OUTPUT_DIR),
            report_to="none",
        ),
    )

    print("Starting training...")
    trainer.train()

    print(f"Saving final adapter to {OUTPUT_DIR}")
    model.save_pretrained(str(OUTPUT_DIR))
    tokenizer.save_pretrained(str(OUTPUT_DIR))

    print("Done. Push the adapter to Hugging Face Hub with:")
    print("  from huggingface_hub import HfApi")
    print(f"  HfApi().upload_folder(folder_path='{OUTPUT_DIR}', repo_id='your-username/your-adapter-name')")


if __name__ == "__main__":
    main()
