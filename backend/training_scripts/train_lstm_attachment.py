import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset
import numpy as np

# --- 1. Define LSTM Architecture ---
class AttachmentLSTM(nn.Module):
    def __init__(self, vocab_size, embedding_dim, hidden_dim, output_dim):
        super(AttachmentLSTM, self).__init__()
        self.embedding = nn.Embedding(vocab_size, embedding_dim)
        self.lstm = nn.LSTM(embedding_dim, hidden_dim, batch_first=True)
        self.fc = nn.Linear(hidden_dim, output_dim)
        self.sigmoid = nn.Sigmoid()

    def forward(self, text):
        # text: [batch_size, sequence_length]
        embedded = self.embedding(text)
        # embedded: [batch_size, sequence_length, embedding_dim]
        lstm_out, (hidden, cell) = self.lstm(embedded)
        # We take the output of the last time step
        last_hidden = hidden[-1, :, :]
        out = self.fc(last_hidden)
        return self.sigmoid(out)

# --- 2. Prepare Data ---
import os
import pandas as pd

vocab_size = 5000
seq_length = 100

def simple_tokenize(text, seq_len=100, vocab_size=5000):
    text = str(text)
    tokens = [ord(c) % vocab_size for c in text[:seq_len]]
    if len(tokens) < seq_len:
        tokens += [0] * (seq_len - len(tokens))
    return tokens

if os.path.exists("dataset/attachments.csv"):
    print("Loading real dataset from dataset/attachments.csv...")
    df = pd.read_csv("dataset/attachments.csv")
    df.columns = df.columns.str.lower()
    
    if 'text' in df.columns and 'label' in df.columns:
        X_real = [simple_tokenize(txt) for txt in df['text']]
        X_tensor = torch.tensor(X_real, dtype=torch.long)
        y_tensor = torch.tensor(df['label'].values, dtype=torch.float32).unsqueeze(1)
        dataset = TensorDataset(X_tensor, y_tensor)
        dataloader = DataLoader(dataset, batch_size=32, shuffle=True)
    else:
        print("ERROR: dataset/attachments.csv must have 'text' and 'label' columns.")
        exit(1)
else:
    print("WARNING: dataset/attachments.csv not found. Generating dummy tokens...")
    num_samples = 200
    X_dummy = torch.randint(0, vocab_size, (num_samples, seq_length))
    y_dummy = torch.randint(0, 2, (num_samples, 1)).float()
    dataset = TensorDataset(X_dummy, y_dummy)
    dataloader = DataLoader(dataset, batch_size=32, shuffle=True)

# --- 3. Training Loop ---
embedding_dim = 64
hidden_dim = 128
output_dim = 1

model = AttachmentLSTM(vocab_size, embedding_dim, hidden_dim, output_dim)
criterion = nn.BCELoss()
optimizer = optim.Adam(model.parameters(), lr=0.005)

epochs = 5
print("Starting LSTM training...")
for epoch in range(epochs):
    epoch_loss = 0.0
    for batch_X, batch_y in dataloader:
        optimizer.zero_grad()
        outputs = model(batch_X)
        loss = criterion(outputs, batch_y)
        loss.backward()
        optimizer.step()
        epoch_loss += loss.item()
    print(f"Epoch {epoch+1}/{epochs}, Loss: {epoch_loss/len(dataloader):.4f}")

# --- 4. Save Model ---
torch.save(model.state_dict(), 'attachment_lstm_model.pt')
print("Model state dict saved to 'attachment_lstm_model.pt'")
