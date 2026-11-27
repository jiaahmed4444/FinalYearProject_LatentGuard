import numpy as np
import matplotlib.pyplot as plt

# Latencies from your sqli attack run (in milliseconds)
latencies = [22, 38, 26, 6, 29, 7, 20, 21, 17, 27,
             17, 26, 28, 22, 21, 806, 29, 10, 28, 24,
             9, 31, 19, 36, 11, 9, 27, 9, 24, 14,
             7, 38, 40, 47, 12, 26, 10, 75, 24, 12,
             13, 19, 19, 25]

p50 = np.percentile(latencies, 50)
p95 = np.percentile(latencies, 95)
p99 = np.percentile(latencies, 99)

plt.figure(figsize=(10, 6))
plt.hist(latencies, bins=25, color='#3B82F6', alpha=0.75, edgecolor='white')
plt.axvline(p50, color='#10B981', linestyle='--', linewidth=2, label=f'p50 = {p50:.1f} ms')
plt.axvline(p95, color='#F59E0B', linestyle='--', linewidth=2, label=f'p95 = {p95:.1f} ms')
plt.axvline(p99, color='#EF4444', linestyle='--', linewidth=2, label=f'p99 = {p99:.1f} ms')
plt.title('Latency Distribution (p50 / p95 / p99)', fontsize=16)
plt.xlabel('Latency (ms)', fontsize=14)
plt.ylabel('Request Count', fontsize=14)
plt.legend(fontsize=12)
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig('../models/latency_distribution.png', dpi=150)
print(f"p50 = {p50:.1f} ms")
print(f"p95 = {p95:.1f} ms")
print(f"p99 = {p99:.1f} ms")
print("Saved: ml/models/latency_distribution.png")
plt.show()