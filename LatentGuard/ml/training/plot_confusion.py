import matplotlib.pyplot as plt

# Your actual results:
# 22 sqli attacks -> all 22 blocked (True Positives)
# 12 benign Juice Shop flows -> all 12 allowed (True Negatives)
# 0 attacks leaked (False Negatives)
# 0 benign blocked (False Positives)

tn = 12   # benign correctly allowed
fp = 0    # benign wrongly blocked
fn = 0    # attacks wrongly allowed
tp = 22   # attacks correctly blocked

# Build the 2x2 matrix
matrix = [[tn, fp],
          [fn, tp]]

fig, ax = plt.subplots(figsize=(7, 6))
im = ax.imshow(matrix, cmap='Blues')

# Add text annotations
for i in range(2):
    for j in range(2):
        ax.text(j, i, str(matrix[i][j]),
                ha='center', va='center',
                color='white' if matrix[i][j] > 15 else 'black',
                fontsize=24, fontweight='bold')

ax.set_xticks([0, 1])
ax.set_yticks([0, 1])
ax.set_xticklabels(['Allowed', 'Blocked'], fontsize=13)
ax.set_yticklabels(['Benign', 'Attack'], fontsize=13)
ax.set_xlabel('Predicted', fontsize=14, fontweight='bold')
ax.set_ylabel('Actual', fontsize=14, fontweight='bold')
ax.set_title('Confusion Matrix - Attack Battery vs Benign Traffic', fontsize=14, pad=12)

plt.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
plt.tight_layout()
plt.savefig('../models/confusion_matrix.png', dpi=150)
print("Saved: ml/models/confusion_matrix.png")
print(f"TN={tn}, FP={fp}, FN={fn}, TP={tp}")
plt.show()