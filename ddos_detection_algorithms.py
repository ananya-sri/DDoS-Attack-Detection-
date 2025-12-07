# Complete DDoS Detection System Implementation
# Algorithms 1, 2, and modified Algorithm 3 with KS + Shannon Entropy

import numpy as np
import pandas as pd
from scipy import stats
import math
from collections import Counter, defaultdict
import time
from datetime import datetime, timedelta
import random

suffixes = ['1st', '2nd', '3rd', '4th', '5th', '6th', '7th']
class SourceIPTable:
    """Source-IP distribution table implementation (Algorithm 1)"""

    def __init__(self):
        self.table = {}
        self.timer_start = time.time()
        self.timer_interval = 10  # 10 seconds as specified in paper

    def process_packet(self, source_ip, dest_ip, packet_size, port):
        """
        Algorithm 1: Establishing a source-IP distribution table
        """
        # Initialize or update source IP entry
        if source_ip not in self.table:
            self.table[source_ip] = {
                'source_ip': source_ip,
                'ports': {port},
                'group': -1,  # Will be assigned by Algorithm 2
                # Packet count information
                'past_7th_day_count': 0, 'past_6th_day_count': 0, 'past_5th_day_count': 0,
                'past_4th_day_count': 0, 'past_3rd_day_count': 0, 'past_2nd_day_count': 0,
                'past_1st_day_count': 0, 'current_day_count': 0,
                'one_week_count': 0, 'past_10_sec_count': 0,
                # Packet size information  
                'past_7th_day_size': 0, 'past_6th_day_size': 0, 'past_5th_day_size': 0,
                'past_4th_day_size': 0, 'past_3rd_day_size': 0, 'past_2nd_day_size': 0,
                'past_1st_day_size': 0, 'current_day_size': 0,
                'one_week_size': 0, 'past_10_sec_size': 0,
                '10_sec_base_count': 0, '10_sec_base_size': 0
            }

        # Update packet information
        entry = self.table[source_ip]
        entry['past_10_sec_count'] += 1
        entry['past_10_sec_size'] += packet_size
        entry['ports'].add(port)

        # Check if 10-second timer has expired
        if time.time() - self.timer_start >= self.timer_interval:
            self._accumulate_daily_stats()
            self._reset_10_sec_counters()
            self.timer_start = time.time()
            return True  # Indicates need for detection (Algorithm 3)

        return False

    def _accumulate_daily_stats(self):
        """Accumulate 10-second stats into daily stats"""
        for entry in self.table.values():
            entry['current_day_count'] += entry['past_10_sec_count']
            entry['current_day_size'] += entry['past_10_sec_size']

    def _reset_10_sec_counters(self):
        """Reset 10-second counters"""
        for entry in self.table.values():
            entry['past_10_sec_count'] = 0
            entry['past_10_sec_size'] = 0

class BaselineProfile:
    """Baseline profile establishment implementation (Algorithm 2)"""

    def __init__(self):
        self.baseline_count_groups = {}  # Group baseline for packet counts
        self.baseline_size_groups = {}   # Group baseline for packet sizes
        self.group_classifications = {}  # IP to group mapping
        self.last_update = time.time()
        self.update_interval = 24 * 3600  # 24 hours

    def establish_baseline(self, source_ip_table):
        """
        Algorithm 2: Establishing a baseline profile
        """
        # Check if 24-hour timer has expired
        if time.time() - self.last_update < self.update_interval:
            return

        # Step 1: Shift daily counts (past 7 days)
        self._shift_daily_counts(source_ip_table)

        # Step 2: Calculate one-week totals
        self._calculate_weekly_totals(source_ip_table)

        # Step 3: Sort and classify into 13 groups
        self._classify_into_groups(source_ip_table, 'current_day_count')
        self._classify_into_groups(source_ip_table, 'current_day_size')

        # Step 4: Calculate baseline values for each group
        self._calculate_group_baselines(source_ip_table)

        self.last_update = time.time()

    def _shift_daily_counts(self, source_ip_table):
        """Shift past daily counts and sizes"""
        for entry in source_ip_table.table.values():
            # Shift counts
            for i in range(6, 0, -1):
                entry[f'past_{suffixes[i]}_day_count'] = entry[f'past_{suffixes[i-1]}_day_count']
                entry[f'past_{suffixes[i]}_day_size'] = entry[f'past_{suffixes[i-1]}_day_size']
                

            # Move current to past-1st
            entry['past_1st_day_count'] = entry['current_day_count']
            entry['past_1st_day_size'] = entry['current_day_size']

            # Reset current
            entry['current_day_count'] = 0
            entry['current_day_size'] = 0

    def _calculate_weekly_totals(self, source_ip_table):
        """Calculate one-week totals"""
        for entry in source_ip_table.table.values():
            entry['one_week_count'] = sum([entry[f'past_{suffix}_day_count'] for suffix in suffixes])
            entry['one_week_size'] = sum([entry[f'past_{suffix}_day_size'] for suffix in suffixes])
                
            # Calculate 10-sec baseline (average per 10 seconds over past week)
            entry['10_sec_base_count'] = entry['one_week_count'] / (7 * 24 * 60 * 6)  # 6 periods of 10 sec per minute
            entry['10_sec_base_size'] = entry['one_week_size'] / (7 * 24 * 60 * 6)

    def _classify_into_groups(self, source_ip_table, sort_field):
        """Classify IPs into 13 groups based on traffic volume"""
        # Sort IPs by the specified field
        sorted_ips = sorted(
            source_ip_table.table.items(),
            key=lambda x: x[1][sort_field],
            reverse=True
        )

        # Group classification as per paper
        group_ranges = [
            (0, 1),      # Group 0: rank 1 (top 1)
            (1, 3),      # Group 1: rank 2-3 (next 2)
            (3, 7),      # Group 2: rank 4-7 (next 4)
            (7, 15),     # Group 3: rank 8-15 (next 8)
            (15, 31),    # Group 4: rank 16-31 (next 16)
            (31, 63),    # Group 5: rank 32-63 (next 32)
            (63, 127),   # Group 6: rank 64-127 (next 64)
            (127, 255),  # Group 7: rank 128-255 (next 128)
            (255, 511),  # Group 8: rank 256-511 (next 256)
            (511, 1023), # Group 9: rank 512-1023 (next 512)
            (1023, 2047), # Group 10: rank 1024-2047 (next 1024)
            (2047, 4095), # Group 11: rank 2048-4095 (next 2048)
            (4095, float('inf'))  # Group 12: rank 4096 and up
        ]

        # Assign groups
        for group_id, (start_rank, end_rank) in enumerate(group_ranges):
            for rank in range(start_rank, min(end_rank, len(sorted_ips))):
                ip, entry = sorted_ips[rank]
                entry['group'] = group_id
                self.group_classifications[ip] = group_id

    def _calculate_group_baselines(self, source_ip_table):
        """Calculate baseline values for each group"""
        # Initialize group baselines
        for group_id in range(13):
            self.baseline_count_groups[group_id] = {'total_count': 0, 'ip_count': 0, 'baseline': 0}
            self.baseline_size_groups[group_id] = {'total_size': 0, 'ip_count': 0, 'baseline': 0}

        # Accumulate group statistics
        for entry in source_ip_table.table.values():
            group_id = entry['group']
            if group_id >= 0:  # Valid group
                self.baseline_count_groups[group_id]['total_count'] += entry['10_sec_base_count']
                self.baseline_count_groups[group_id]['ip_count'] += 1

                self.baseline_size_groups[group_id]['total_size'] += entry['10_sec_base_size']
                self.baseline_size_groups[group_id]['ip_count'] += 1

        # Calculate baseline averages
        for group_id in range(13):
            count_group = self.baseline_count_groups[group_id]
            size_group = self.baseline_size_groups[group_id]

            if count_group['ip_count'] > 0:
                count_group['baseline'] = count_group['total_count']
                size_group['baseline'] = size_group['total_size']

class AttackDetector:
    """Modified Algorithm 3: KS Test + Shannon Entropy Detection"""

    def __init__(self, significance_level=0.05, entropy_threshold_factor=2.0):
        self.significance_level = significance_level
        self.entropy_threshold_factor = entropy_threshold_factor

    def detect_attack(self, source_ip_table, baseline_profile):
        """
        Modified Algorithm 3: Using KS test and Shannon entropy
        """
        attack_detected = False
        attack_info = {
            'ks_attack': False,
            'entropy_attack': False,
            'suspicious_ips': [],
            'affected_groups': [],
            'detection_details': {}
        }

        # Method 1: Kolmogorov-Smirnov Test
        ks_detected = self._ks_test_detection(source_ip_table, baseline_profile, attack_info)

        # Method 2: Shannon Entropy Analysis  
        entropy_detected = self._entropy_detection(source_ip_table, baseline_profile, attack_info)

        attack_detected = ks_detected or entropy_detected
        attack_info['ks_attack'] = ks_detected
        attack_info['entropy_attack'] = entropy_detected

        return attack_detected, attack_info

    def _ks_test_detection(self, source_ip_table, baseline_profile, attack_info):
        """Kolmogorov-Smirnov test for distribution changes"""
        attack_detected = False

        # Analyze each group
        for group_id in range(13):
            current_group_data = []
            baseline_group_data = []

            # Extract current and baseline data for this group
            for ip, entry in source_ip_table.table.items():
                if entry['group'] == group_id:
                    current_group_data.append(entry['past_10_sec_count'])
                    # Use 10-sec baseline as historical data
                    baseline_group_data.append(entry['10_sec_base_count'])

            if len(current_group_data) >= 5 and len(baseline_group_data) >= 5:  # Minimum samples
                # Perform two-sample KS test
                ks_statistic, p_value = stats.ks_2samp(baseline_group_data, current_group_data)

                attack_info['detection_details'][f'group_{group_id}_ks'] = {
                    'ks_statistic': ks_statistic,
                    'p_value': p_value,
                    'samples_current': len(current_group_data),
                    'samples_baseline': len(baseline_group_data)
                }

                if p_value < self.significance_level:
                    attack_detected = True
                    attack_info['affected_groups'].append(group_id)

                    # Identify top suspicious IPs in this group
                    group_ips = [(ip, entry['past_10_sec_count']) for ip, entry in source_ip_table.table.items() 
                                if entry['group'] == group_id]
                    group_ips.sort(key=lambda x: x[1], reverse=True)

                    # Top 5 suspicious IPs or 80% of group traffic contributors
                    k = min(5, max(1, int(0.8 * len(group_ips))))
                    suspicious_ips = [ip for ip, count in group_ips[:k]]
                    attack_info['suspicious_ips'].extend(suspicious_ips)

        return attack_detected

    def _entropy_detection(self, source_ip_table, baseline_profile, attack_info):
        """Shannon entropy-based anomaly detection"""
        attack_detected = False

        # Calculate current entropy for different features
        features = ['source_ips', 'packet_counts', 'packet_sizes']

        for feature in features:
            current_entropy = self._calculate_feature_entropy(source_ip_table, feature)
            baseline_entropy = self._get_baseline_entropy(baseline_profile, feature)

            entropy_change = abs(current_entropy - baseline_entropy)
            threshold = baseline_entropy / self.entropy_threshold_factor

            attack_info['detection_details'][f'{feature}_entropy'] = {
                'current_entropy': current_entropy,
                'baseline_entropy': baseline_entropy,
                'entropy_change': entropy_change,
                'threshold': threshold
            }

            if entropy_change > threshold:
                attack_detected = True

        # Group-level entropy analysis
        for group_id in range(13):
            group_ips = [entry['past_10_sec_count'] for entry in source_ip_table.table.values() 
                        if entry['group'] == group_id]

            if len(group_ips) > 0:
                current_entropy = self._calculate_shannon_entropy(group_ips)
                baseline_entropy = baseline_profile.baseline_count_groups.get(group_id, {}).get('baseline', 1.0)

                # Convert baseline to entropy estimate (simplified)
                if baseline_entropy > 0:
                    baseline_entropy_est = math.log2(max(1, baseline_entropy))

                    if abs(current_entropy - baseline_entropy_est) > baseline_entropy_est / 2:
                        attack_detected = True
                        attack_info['affected_groups'].append(group_id)

        return attack_detected

    def _calculate_feature_entropy(self, source_ip_table, feature):
        """Calculate entropy for specific feature"""
        if feature == 'source_ips':
            # Entropy of source IP distribution
            ip_counts = [1 for _ in source_ip_table.table.keys()]  # Each IP appears once
            return self._calculate_shannon_entropy(ip_counts)

        elif feature == 'packet_counts':
            # Entropy of packet count distribution
            counts = [entry['past_10_sec_count'] for entry in source_ip_table.table.values()]
            return self._calculate_shannon_entropy(counts)

        elif feature == 'packet_sizes':
            # Entropy of packet size distribution
            sizes = [entry['past_10_sec_size'] for entry in source_ip_table.table.values()]
            return self._calculate_shannon_entropy(sizes)

        return 0.0

    def _calculate_shannon_entropy(self, data):
        """Calculate Shannon entropy for given data"""
        if len(data) == 0:
            return 0.0

        # Count frequency of each value
        value_counts = Counter(data)
        total_count = len(data)

        # Calculate entropy
        entropy = 0.0
        for count in value_counts.values():
            if count > 0:
                probability = count / total_count
                entropy -= probability * math.log2(probability)

        return entropy

    def _get_baseline_entropy(self, baseline_profile, feature):
        """Get baseline entropy for feature (simplified implementation)"""
        # In real implementation, this would be calculated from historical data
        # Here we provide reasonable defaults
        baseline_entropies = {
            'source_ips': 3.0,      # Typical entropy for IP distribution
            'packet_counts': 2.5,   # Typical entropy for packet counts
            'packet_sizes': 4.0     # Typical entropy for packet sizes
        }
        return baseline_entropies.get(feature, 2.0)
