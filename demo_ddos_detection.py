
#!/usr/bin/env python3
"""
Complete DDoS Detection System Demo
Demonstrates Algorithm 1, Algorithm 2, and modified Algorithm 3 (KS + Shannon Entropy)
"""

import pandas as pd
import numpy as np
import sys
import time
from ddos_detection_algorithms import SourceIPTable, BaselineProfile, AttackDetector
from ddos_detection_evaluator import DDoSDetectionEvaluator

def main():
    print("="*80)
    print("DDoS DETECTION SYSTEM DEMO")
    print("Algorithms 1, 2, and modified Algorithm 3 (KS + Shannon Entropy)")
    print("="*80)

    # Load datasets
    print("\n1. Loading datasets...")
    try:
        normal_data = pd.read_csv("C:\\Users\\Aditya Parihar\\Downloads\\normal_traffic_dataset (1).csv")
        resource_attack_data = pd.read_csv("C:\\Users\\Aditya Parihar\\Downloads\\resource_attack_dataset (1).csv") 
        bandwidth_attack_data = pd.read_csv("C:\\Users\\Aditya Parihar\\Downloads\\bandwidth_attack_dataset (1).csv")

        print(f"✓ Normal traffic: {len(normal_data)} packets")
        print(f"✓ Resource attack: {len(resource_attack_data)} packets")
        print(f"✓ Bandwidth attack: {len(bandwidth_attack_data)} packets")
    except FileNotFoundError as e:
        print(f"❌ Error: {e}")
        print("Please ensure dataset files are in the same directory.")
        return

    # Initialize system components
    print("\n2. Initializing detection system components...")
    source_ip_table = SourceIPTable()  # Algorithm 1
    baseline_profile = BaselineProfile()  # Algorithm 2
    detector = AttackDetector(significance_level=0.05, entropy_threshold_factor=2.0)  # Modified Algorithm 3
    evaluator = DDoSDetectionEvaluator()

    print("✓ Source IP table initialized (Algorithm 1)")
    print("✓ Baseline profile initialized (Algorithm 2)") 
    print("✓ KS + Shannon entropy detector initialized (Modified Algorithm 3)")
    print("✓ Evaluator initialized")

    # Establish baseline using normal traffic
    print("\n3. Establishing baseline profile with normal traffic...")

    # Process a subset of normal traffic to establish baseline
    baseline_sample = normal_data.sample(n=min(1000, len(normal_data))).copy()

    for idx, packet in baseline_sample.iterrows():
        source_ip_table.process_packet(
            packet['source_ip'],
            packet['dest_ip'],
            packet['packet_size'], 
            packet['port']
        )

    # Force baseline establishment
    baseline_profile.last_update = 0  # Force immediate update
    baseline_profile.establish_baseline(source_ip_table)
    print(f"✓ Baseline established with {len(baseline_sample)} packets")

    # Test on different datasets
    datasets = [
        ("Normal Traffic", normal_data.sample(n=min(500, len(normal_data)))),
        ("Resource Consumption Attack", resource_attack_data.sample(n=min(800, len(resource_attack_data)))),
        ("Bandwidth Consumption Attack", bandwidth_attack_data.sample(n=min(800, len(bandwidth_attack_data))))
    ]

    results = {}

    for dataset_name, dataset in datasets:
        print(f"\n4. Testing on {dataset_name}...")
        print("-" * 50)

        # Reset detection system for clean test
        test_source_ip_table = SourceIPTable()
        test_baseline_profile = BaselineProfile()

        # Copy baseline from established profile
        test_baseline_profile.baseline_count_groups = baseline_profile.baseline_count_groups.copy()
        test_baseline_profile.baseline_size_groups = baseline_profile.baseline_size_groups.copy()
        test_baseline_profile.group_classifications = baseline_profile.group_classifications.copy()

        # Evaluate on dataset
        metrics = evaluator.evaluate_detection_system(
            dataset, test_source_ip_table, test_baseline_profile, detector
        )

        results[dataset_name] = metrics
        evaluator.print_evaluation_results(metrics, dataset_name)

    # Compare all results
    print("\n5. Final Algorithm Comparison")
    print("="*80)
    comparison_df = evaluator.compare_algorithms(results)

    # Save results
    comparison_df.to_csv('detection_results_comparison.csv', index=False)
    print("\n✓ Results saved to detection_results_comparison.csv")

    from attack_results_store import store_and_aggregate_results
    agg_df = store_and_aggregate_results(results, storage_path='attack_results_history.csv', keep_last_n=None)

    print("\nDemo completed successfully!")

if __name__ == "__main__":
    main()

