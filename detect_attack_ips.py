import pandas as pd
import numpy as np
from scipy import stats

df = pd.read_csv('mixed_traffic_with_attacks.csv')

BATCH_SIZE = 50
KS_SIGNIFICANCE = 0.05
ENTROPY_DIFF_THRESHOLD = 0.6
EPS = 1e-12

# Build baseline
baseline = df[df['is_attack'] == False].head(1000)
base_vals = baseline['packet_size'].values

# Baseline entropy
bins = np.histogram(base_vals, bins=10)[0]
base_entropy = -np.sum((bins/np.sum(bins)+EPS)*np.log2(bins/np.sum(bins)+EPS))

suspicious_ips = set()

# Batch detection
for start in range(0, len(df), BATCH_SIZE):
    batch = df.iloc[start:start+BATCH_SIZE]
    batch_vals = batch['packet_size'].values

    # KS Test
    ks_stat, ks_p = stats.ks_2samp(base_vals, batch_vals)

    # Entropy
    bbins = np.histogram(batch_vals, bins=10)[0]
    batch_entropy = -np.sum((bbins/np.sum(bbins)+EPS)*np.log2(bbins/np.sum(bbins)+EPS))

    entropy_diff = abs(batch_entropy - base_entropy)

    detected = (ks_p < KS_SIGNIFICANCE) or (entropy_diff > ENTROPY_DIFF_THRESHOLD)

    if detected:
        # ONLY collect the attack IPs
        attacking_ips = batch[batch['is_attack'] == True]['source_ip'].unique()
        suspicious_ips.update(attacking_ips)

# FINAL OUTPUT → ONLY IPs
for ip in suspicious_ips:
    print(ip)
