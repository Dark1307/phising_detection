import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset
import numpy as np

# --- 1. Define CNN Architecture ---
class QRPhishingCNN(nn.Module):
    def __init__(self):
        super(QRPhishingCNN, self).__init__()
        # Input shape: (Batch, Channels, Height, Width) -> (B, 1, 128, 128) assuming grayscale
        self.conv1 = nn.Conv2d(in_channels=1, out_channels=16, kernel_size=3, padding=1)
        self.relu = nn.ReLU()
        self.pool = nn.MaxPool2d(kernel_size=2, stride=2)
        
        self.conv2 = nn.Conv2d(in_channels=16, out_channels=32, kernel_size=3, padding=1)
        
        # After two pooling layers (128 -> 64 -> 32), size is 32x32x32 = 32768
        self.fc1 = nn.Linear(32 * 32 * 32, 128)
        self.fc2 = nn.Linear(128, 1)
        self.sigmoid = nn.Sigmoid()

    def forward(self, x):
        x = self.pool(self.relu(self.conv1(x)))
        x = self.pool(self.relu(self.conv2(x)))
        x = x.view(x.size(0), -1) # Flatten
        x = self.relu(self.fc1(x))
        x = self.sigmoid(self.fc2(x))
        return x

# --- 2. Prepare Data ---
import os
from torchvision import datasets, transforms

if os.path.exists("dataset/qr_images/phishing") and os.path.exists("dataset/qr_images/safe"):
    print("Loading real images from dataset/qr_images...")
    transform = transforms.Compose([
        transforms.Resize((128, 128)),
        transforms.Grayscale(num_output_channels=1),
        transforms.ToTensor()
    ])
    dataset = datasets.ImageFolder("dataset/qr_images", transform=transform)
    dataloader = DataLoader(dataset, batch_size=16, shuffle=True)
else:
    print("WARNING: dataset/qr_images not found. Generating dummy image tensors...")
    num_samples = 100
    X_dummy = torch.randn(num_samples, 1, 128, 128) # 100 images, 1 channel, 128x128
    y_dummy = torch.randint(0, 2, (num_samples, 1)).float()
    dataset = TensorDataset(X_dummy, y_dummy)
    dataloader = DataLoader(dataset, batch_size=16, shuffle=True)

# --- 3. Training Loop ---
model = QRPhishingCNN()
criterion = nn.BCELoss()
optimizer = optim.Adam(model.parameters(), lr=0.001)

epochs = 5
print("Starting training...")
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
torch.save(model.state_dict(), 'qr_cnn_model.pt')
print("Model state dict saved to 'qr_cnn_model.pt'")
