
# DDoS Detection System Evaluator
# Calculates precision, recall, F1-score and other performance metrics

import numpy as np
import pandas as pd
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix, classification_report
import time
from collections import defaultdict

class DDoSDetectionEvaluator:
    """
    Evaluator for DDoS detection algorithms
    Calculates precision, recall, F1-score and other metrics
    """

    def __init__(self):
        self.results = {}
        self.detection_history = []

    def evaluate_detection_system(self, dataset, source_ip_table, baseline_profile, detector):
        """
        Evaluate the complete detection system on a dataset
        """
        print(f"Evaluating detection system on {len(dataset)} packets...")

        # Initialize tracking variables
        true_labels = []
        predicted_labels = []
        detection_times = []

        # Process packets in temporal order
        current_10sec_batch = []
        last_timestamp = None

        for idx, packet in dataset.iterrows():
            timestamp = pd.to_datetime(packet['timestamp'])

            # Initialize first timestamp
            if last_timestamp is None:
                last_timestamp = timestamp

            # Check if we need to process a 10-second batch
            if (timestamp - last_timestamp).total_seconds() >= 10:
                # Process current batch
                if current_10sec_batch:
                    batch_result = self._evaluate_batch(
                        current_10sec_batch, source_ip_table, 
                        baseline_profile, detector
                    )

                    true_labels.extend(batch_result['true_labels'])
                    predicted_labels.extend(batch_result['predicted_labels'])
                    detection_times.append(batch_result['detection_time'])

                # Reset for next batch
                current_10sec_batch = []
                last_timestamp = timestamp

            # Add packet to current batch
            current_10sec_batch.append({
                'source_ip': packet['source_ip'],
                'dest_ip': packet['dest_ip'],
                'port': packet['port'],
                'packet_size': packet['packet_size'],
                'is_attack': packet['is_attack'],
                'timestamp': timestamp
            })

        # Process final batch
        if current_10sec_batch:
            batch_result = self._evaluate_batch(
                current_10sec_batch, source_ip_table, 
                baseline_profile, detector
            )
            true_labels.extend(batch_result['true_labels'])
            predicted_labels.extend(batch_result['predicted_labels'])
            detection_times.append(batch_result['detection_time'])

        # Calculate metrics
        metrics = self._calculate_metrics(true_labels, predicted_labels, detection_times)
        return metrics

    def _evaluate_batch(self, batch, source_ip_table, baseline_profile, detector):
        """Evaluate a single 10-second batch"""
        start_time = time.time()

        # Process each packet in the batch
        for packet in batch:
            source_ip_table.process_packet(
                packet['source_ip'],
                packet['dest_ip'], 
                packet['packet_size'],
                packet['port']
            )

        # Update baseline profile
        baseline_profile.establish_baseline(source_ip_table)

        # Perform attack detection
        attack_detected, attack_info = detector.detect_attack(source_ip_table, baseline_profile)

        detection_time = time.time() - start_time

        # Determine true labels for this batch
        true_attack = any(packet['is_attack'] for packet in batch)

        return {
            'true_labels': [true_attack],
            'predicted_labels': [attack_detected],
            'detection_time': detection_time,
            'attack_info': attack_info
        }

    def _calculate_metrics(self, true_labels, predicted_labels, detection_times):
        """Calculate evaluation metrics"""

        # Convert to numpy arrays
        y_true = np.array(true_labels,dtype=int)
        y_pred = np.array(predicted_labels,dtype=int)

        # Calculate basic metrics
        precision = precision_score(y_true, y_pred, zero_division=0)
        recall = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)

        # Calculate confusion matrix
        tn, fp, fn, tp = confusion_matrix(y_true, y_pred,labels=[0,1]).ravel()

        # Calculate additional metrics
        accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0
        specificity = tn / (tn + fp) if (tn + fp) > 0 else 0

        # Detection performance metrics
        avg_detection_time = np.mean(detection_times)
        max_detection_time = np.max(detection_times)

        metrics = {
            'precision': precision,
            'recall': recall,
            'f1_score': f1,
            'accuracy': accuracy,
            'specificity': specificity,
            'true_positives': tp,
            'true_negatives': tn,
            'false_positives': fp,
            'false_negatives': fn,
            'avg_detection_time': avg_detection_time,
            'max_detection_time': max_detection_time,
            'total_batches': len(true_labels)
        }

        return metrics

    def print_evaluation_results(self, metrics, dataset_name="Dataset"):
        """Print formatted evaluation results"""
        print(f"\n{'='*60}")
        print(f"EVALUATION RESULTS - {dataset_name.upper()}")
        print(f"{'='*60}")

        print(f"Detection Performance:")
        print(f"  Precision:     {metrics['precision']:.4f}")
        print(f"  Recall:        {metrics['recall']:.4f}")
        print(f"  F1-Score:      {metrics['f1_score']:.4f}")
        print(f"  Accuracy:      {metrics['accuracy']:.4f}")
        print(f"  Specificity:   {metrics['specificity']:.4f}")

        print(f"\nConfusion Matrix:")
        print(f"  True Positives:  {metrics['true_positives']}")
        print(f"  True Negatives:  {metrics['true_negatives']}")
        print(f"  False Positives: {metrics['false_positives']}")
        print(f"  False Negatives: {metrics['false_negatives']}")

        print(f"\nTiming Performance:")
        print(f"  Avg Detection Time: {metrics['avg_detection_time']:.4f} seconds")
        print(f"  Max Detection Time: {metrics['max_detection_time']:.4f} seconds")
        print(f"  Total Batches:      {metrics['total_batches']}")

        # Performance interpretation
        print(f"\nPerformance Interpretation:")
        if metrics['f1_score'] >= 0.9:
            print(f"  🟢 EXCELLENT: F1-Score >= 0.9")
        elif metrics['f1_score'] >= 0.8:
            print(f"  🟡 GOOD: F1-Score >= 0.8")
        elif metrics['f1_score'] >= 0.7:
            print(f"  🟠 FAIR: F1-Score >= 0.7") 
        else:
            print(f"  🔴 POOR: F1-Score < 0.7")

    
    def compare_algorithms(self, results_dict):
        """Compare multiple algorithm results"""
        print(f"\n{'='*80}")
        print(f"ALGORITHM COMPARISON")
        print(f"{'='*80}")

        # Create comparison dataframe
        comparison_data = []
        for algo_name, metrics in results_dict.items():
            comparison_data.append({
                'Algorithm': algo_name,
                'Precision': f"{metrics['precision']:.4f}",
                'Recall': f"{metrics['recall']:.4f}",
                'F1-Score': f"{metrics['f1_score']:.4f}",
                'Accuracy': f"{metrics['accuracy']:.4f}",
                'Avg Time (s)': f"{metrics['avg_detection_time']:.4f}"
            })

        comparison_df = pd.DataFrame(comparison_data)
        print(comparison_df.to_string(index=False))

        # Find best performing algorithm
        best_f1 = max(results_dict.items(), key=lambda x: x[1]['f1_score'])
        print(f"\n🏆 Best F1-Score: {best_f1[0]} ({best_f1[1]['f1_score']:.4f})")

        return comparison_df
