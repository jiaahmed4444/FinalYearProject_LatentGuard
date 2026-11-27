import json
import matplotlib.pyplot as plt

epochs = []
losses = []
val_losses = []

with open('../models/autoencoder.progress.jsonl', 'r') as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        data = json.loads(line)
        epochs.append(data.get('epoch', len(epochs) + 1))
        losses.append(data.get('loss', 0))
        val_losses.append(data.get('val_loss', 0))

print(f"Loaded {len(epochs)} epochs")

plt.figure(figsize=(10, 6))
plt.plot(epochs, losses, label='Training Loss', color='#3B82F6', linewidth=2)
plt.plot(epochs, val_losses, label='Validation Loss', color='#F59E0B', linewidth=2)
plt.title('Autoencoder Reconstruction Error Trend', fontsize=16)
plt.xlabel('Epoch', fontsize=14)
plt.ylabel('Loss', fontsize=14)
plt.legend(fontsize=12)
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig('../models/loss_curve.png', dpi=150)
print("Saved: ml/models/loss_curve.png")
plt.show()