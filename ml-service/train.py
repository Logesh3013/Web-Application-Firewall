"""
Fine-tune DistilBERT for WAF request classification.
Labels: 0=normal, 1=sqli, 2=xss, 3=command_injection
"""
import warnings
warnings.filterwarnings("ignore", category=FutureWarning)
import os
import pandas as pd
import numpy as np
import torch
from torch.utils.data import Dataset, DataLoader
from transformers import DistilBertTokenizerFast, DistilBertForSequenceClassification
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from torch.optim import AdamW

MODEL_DIR = os.getenv("MODEL_DIR", "./model")
DATA_PATH = os.getenv("DATA_PATH", "/app/data/training_data.csv")
EPOCHS = int(os.getenv("EPOCHS", "3"))
BATCH_SIZE = 8
MAX_LEN = 128

LABEL_MAP = {0: "normal", 1: "sqli", 2: "xss", 3: "command_injection"}


class RequestDataset(Dataset):
    def __init__(self, encodings, labels):
        self.encodings = encodings
        self.labels = labels

    def __len__(self):
        return len(self.labels)

    def __getitem__(self, idx):
        item = {k: torch.tensor(v[idx]) for k, v in self.encodings.items()}
        item["labels"] = torch.tensor(self.labels[idx])
        return item


def load_data(path: str):
    df = pd.read_csv(path, escapechar='\\', engine='python')
    # Remap: 1=sqli, 2=cmd_injection → keep as-is; add xss as label 2 from text
    # Dataset uses: 0=normal, 1=sqli, 2=cmd_injection
    # Remap cmd_injection to 3, add xss detection via keyword for demo
    texts = df["text"].tolist()
    labels = []
    for _, row in df.iterrows():
        lbl = int(row["label"])
        text_lower = str(row["text"]).lower()
        if lbl == 0:
            labels.append(0)
        elif lbl == 1:
            # Distinguish XSS from SQLi by keywords
            if any(k in text_lower for k in ["<script", "<img", "<svg", "<iframe", "<body", "<input", "<a href", "<details"]):
                labels.append(2)  # xss
            else:
                labels.append(1)  # sqli
        elif lbl == 2:
            labels.append(3)  # command injection
        else:
            labels.append(lbl)
    return texts, labels


def train():
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"Using device: {device}")

    texts, labels = load_data(DATA_PATH)
    X_train, X_val, y_train, y_val = train_test_split(texts, labels, test_size=0.2, random_state=42)

    tokenizer = DistilBertTokenizerFast.from_pretrained("distilbert-base-uncased")
    train_enc = tokenizer(X_train, truncation=True, padding=True, max_length=MAX_LEN)
    val_enc = tokenizer(X_val, truncation=True, padding=True, max_length=MAX_LEN)

    train_ds = RequestDataset(train_enc, y_train)
    val_ds = RequestDataset(val_enc, y_val)

    model = DistilBertForSequenceClassification.from_pretrained(
        "distilbert-base-uncased", num_labels=4
    ).to(device)

    optimizer = AdamW(model.parameters(), lr=2e-5)
    train_loader = DataLoader(train_ds, batch_size=BATCH_SIZE, shuffle=True)
    val_loader = DataLoader(val_ds, batch_size=BATCH_SIZE)

    for epoch in range(EPOCHS):
        model.train()
        total_loss = 0
        for batch in train_loader:
            optimizer.zero_grad()
            input_ids = batch["input_ids"].to(device)
            attention_mask = batch["attention_mask"].to(device)
            labels_t = batch["labels"].to(device)
            outputs = model(input_ids=input_ids, attention_mask=attention_mask, labels=labels_t)
            outputs.loss.backward()
            optimizer.step()
            total_loss += outputs.loss.item()
        print(f"Epoch {epoch+1}/{EPOCHS} — Loss: {total_loss/len(train_loader):.4f}")

    # Evaluate
    model.eval()
    all_preds, all_true = [], []
    with torch.no_grad():
        for batch in val_loader:
            input_ids = batch["input_ids"].to(device)
            attention_mask = batch["attention_mask"].to(device)
            outputs = model(input_ids=input_ids, attention_mask=attention_mask)
            preds = torch.argmax(outputs.logits, dim=1).cpu().numpy()
            all_preds.extend(preds)
            all_true.extend(batch["labels"].numpy())

    print("\nClassification Report:")
    print(classification_report(all_true, all_preds, target_names=list(LABEL_MAP.values())))

    os.makedirs(MODEL_DIR, exist_ok=True)
    model.save_pretrained(MODEL_DIR)
    tokenizer.save_pretrained(MODEL_DIR)
    print(f"Model saved to {MODEL_DIR}")


if __name__ == "__main__":
    train()
