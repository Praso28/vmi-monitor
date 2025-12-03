#!/usr/bin/env python3
"""
Unit tests for the VMI Monitor ML pipeline.
Tests feature extraction, model training, and prediction.
"""

import unittest
import sys
import os
import tempfile
import json
import numpy as np
import pandas as pd
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from ml.train import MLPipeline


class TestMLPipeline(unittest.TestCase):
    """Test cases for the ML training pipeline."""
    
    @classmethod
    def setUpClass(cls):
        """Set up test fixtures."""
        cls.temp_dir = tempfile.mkdtemp()
        cls.model_dir = Path(cls.temp_dir) / "models"
        cls.model_dir.mkdir()
        
        # Create synthetic test data
        cls.test_data_path = Path(cls.temp_dir) / "test_data.csv"
        cls._create_test_data()
    
    @classmethod
    def _create_test_data(cls):
        """Create synthetic test data for testing."""
        np.random.seed(42)
        n_samples = 200
        
        # Feature names (50 features)
        feature_names = [
            'mem_regions', 'exec_regions', 'wx_regions', 'total_mem_mb', 'image_size_mb',
            'has_wx', 'many_exec', 'anon_exec', 'heap_exec', 'stack_exec',
            'mem_f10', 'mem_f11', 'mem_f12', 'mem_f13', 'mem_f14',
            'file_type', 'section_count', 'entry_point', 'no_entry', 'import_count',
            'export_count', 'has_tls', 'has_resources', 'has_debug', 'has_reloc',
            'header_entropy', 'struct_f11', 'struct_f12', 'struct_f13', 'struct_f14',
            'code_entropy', 'high_entropy', 'suspicious_patterns', 'nop_sled_detected', 'shellcode_score',
            'packer_detected', 'stat_f6', 'stat_f7', 'stat_f8', 'stat_f9',
            'thread_count', 'handle_count', 'parent_mismatch', 'hidden_process', 'hollow_indicator',
            'injection_score', 'privilege_level', 'memory_anomaly', 'timing_anomaly', 'network_activity'
        ]
        
        # Generate benign samples
        n_benign = n_samples // 2
        benign_data = {name: np.random.randn(n_benign) * 0.5 for name in feature_names}
        benign_data['label'] = [0] * n_benign
        benign_data['hollow_indicator'] = np.random.uniform(0, 0.2, n_benign)
        benign_data['injection_score'] = np.random.uniform(0, 0.15, n_benign)
        
        # Generate malware samples
        n_malware = n_samples - n_benign
        malware_data = {name: np.random.randn(n_malware) * 0.5 + 0.5 for name in feature_names}
        malware_data['label'] = [1] * n_malware
        malware_data['hollow_indicator'] = np.random.uniform(0.4, 0.9, n_malware)
        malware_data['injection_score'] = np.random.uniform(0.35, 0.8, n_malware)
        
        # Combine and save
        benign_df = pd.DataFrame(benign_data)
        malware_df = pd.DataFrame(malware_data)
        df = pd.concat([benign_df, malware_df], ignore_index=True)
        df = df.sample(frac=1, random_state=42).reset_index(drop=True)  # Shuffle
        df.to_csv(cls.test_data_path, index=False)
    
    def test_data_loading(self):
        """Test that data loads correctly."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        result = pipeline.load_data()
        
        self.assertTrue(result, "Data loading should succeed")
        self.assertIsNotNone(pipeline.X_train, "X_train should be set")
        self.assertIsNotNone(pipeline.X_test, "X_test should be set")
        self.assertIsNotNone(pipeline.y_train, "y_train should be set")
        self.assertIsNotNone(pipeline.y_test, "y_test should be set")
        self.assertEqual(len(pipeline.feature_names), 50, "Should have 50 features")
    
    def test_random_forest_training(self):
        """Test Random Forest model training."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        
        model = pipeline.train_random_forest()
        
        self.assertIsNotNone(model, "Model should be trained")
        self.assertIn('random_forest', pipeline.models, "Model should be in models dict")
    
    def test_svm_training(self):
        """Test SVM model training."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        
        model = pipeline.train_svm()
        
        self.assertIsNotNone(model, "Model should be trained")
        self.assertIn('svm', pipeline.models, "Model should be in models dict")
    
    def test_neural_network_training(self):
        """Test Neural Network model training."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        
        model = pipeline.train_neural_network()
        
        self.assertIsNotNone(model, "Model should be trained")
        self.assertIn('neural_network', pipeline.models, "Model should be in models dict")
    
    def test_gradient_boosting_training(self):
        """Test Gradient Boosting model training."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        
        model = pipeline.train_gradient_boosting()
        
        self.assertIsNotNone(model, "Model should be trained")
        self.assertIn('gradient_boosting', pipeline.models, "Model should be in models dict")
    
    def test_model_evaluation(self):
        """Test model evaluation metrics."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        pipeline.train_random_forest()
        
        metrics = pipeline.evaluate_model('random_forest')
        
        self.assertIsNotNone(metrics, "Metrics should be returned")
        self.assertIn('accuracy', metrics, "Should have accuracy")
        self.assertIn('precision', metrics, "Should have precision")
        self.assertIn('recall', metrics, "Should have recall")
        self.assertIn('f1_score', metrics, "Should have f1_score")
        self.assertIn('auc_roc', metrics, "Should have auc_roc")
        
        # Check metric ranges
        self.assertGreaterEqual(metrics['accuracy'], 0.0)
        self.assertLessEqual(metrics['accuracy'], 1.0)
        self.assertGreaterEqual(metrics['precision'], 0.0)
        self.assertLessEqual(metrics['precision'], 1.0)
    
    def test_all_models_training(self):
        """Test training all models."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        pipeline.train_all_models()
        
        self.assertEqual(len(pipeline.models), 4, "Should have 4 models")
        self.assertIn('random_forest', pipeline.models)
        self.assertIn('gradient_boosting', pipeline.models)
        self.assertIn('svm', pipeline.models)
        self.assertIn('neural_network', pipeline.models)
    
    def test_model_saving_and_loading(self):
        """Test model persistence."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        pipeline.train_random_forest()
        pipeline.evaluate_all_models()
        pipeline.save_models()
        
        # Check files exist
        self.assertTrue((self.model_dir / "random_forest.pkl").exists())
        self.assertTrue((self.model_dir / "scaler.pkl").exists())
        self.assertTrue((self.model_dir / "metadata.json").exists())
        
        # Load and verify metadata
        with open(self.model_dir / "metadata.json") as f:
            metadata = json.load(f)
        
        self.assertIn('feature_names', metadata)
        self.assertIn('num_features', metadata)
        self.assertEqual(metadata['num_features'], 50)
    
    def test_prediction(self):
        """Test model prediction."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        pipeline.train_random_forest()
        
        # Create test sample
        test_sample = np.random.randn(1, 50)
        test_sample_scaled = pipeline.scaler.transform(test_sample)
        
        prediction = pipeline.models['random_forest'].predict(test_sample_scaled)
        
        self.assertEqual(len(prediction), 1)
        self.assertIn(prediction[0], [0, 1])
    
    def test_accuracy_threshold(self):
        """Test that models meet minimum accuracy threshold."""
        pipeline = MLPipeline(str(self.test_data_path), str(self.model_dir))
        pipeline.load_data()
        pipeline.train_all_models()
        results = pipeline.evaluate_all_models()
        
        # All models should achieve at least 80% accuracy on synthetic data
        for model_name, metrics in results.items():
            self.assertGreaterEqual(
                metrics['accuracy'], 0.80,
                f"{model_name} should achieve at least 80% accuracy"
            )
    
    @classmethod
    def tearDownClass(cls):
        """Clean up test fixtures."""
        import shutil
        shutil.rmtree(cls.temp_dir, ignore_errors=True)


class TestFeatureExtraction(unittest.TestCase):
    """Test cases for feature extraction."""
    
    def test_feature_count(self):
        """Test that we extract the correct number of features."""
        # This tests the expected feature count
        expected_features = 50
        
        # Load metadata from a trained model if available
        model_dir = Path(__file__).parent.parent / "models"
        metadata_path = model_dir / "metadata.json"
        
        if metadata_path.exists():
            with open(metadata_path) as f:
                metadata = json.load(f)
            self.assertEqual(
                metadata['num_features'], expected_features,
                f"Should have {expected_features} features"
            )
    
    def test_feature_names(self):
        """Test that feature names are consistent."""
        expected_feature_categories = [
            'mem_',      # Memory features
            'exec_',     # Execution features
            'wx_',       # W+X features
            'code_',     # Code features
            'hollow_',   # Hollowing indicators
            'injection_' # Injection indicators
        ]
        
        model_dir = Path(__file__).parent.parent / "models"
        metadata_path = model_dir / "metadata.json"
        
        if metadata_path.exists():
            with open(metadata_path) as f:
                metadata = json.load(f)
            
            feature_names = metadata.get('feature_names', [])
            
            # Check that key feature categories are present
            for category in expected_feature_categories:
                has_category = any(category in name for name in feature_names)
                self.assertTrue(
                    has_category,
                    f"Should have features starting with '{category}'"
                )


class TestDataGeneration(unittest.TestCase):
    """Test cases for synthetic data generation."""
    
    def test_realistic_data_generation(self):
        """Test that realistic data generator works."""
        from dataset.generate_realistic_data import generate_dataset

        # Generate dataset
        df = generate_dataset(
            n_benign=50,
            n_malware=25,
            difficulty='medium'
        )

        # Verify output
        self.assertEqual(len(df), 75, "Should have 75 samples")
        self.assertIn('label', df.columns, "Should have label column")

        # Check class distribution
        benign_count = (df['label'] == 0).sum()
        malware_count = (df['label'] == 1).sum()
        self.assertEqual(benign_count, 50, "Should have 50 benign samples")
        self.assertEqual(malware_count, 25, "Should have 25 malware samples")


if __name__ == '__main__':
    # Run tests with verbosity
    unittest.main(verbosity=2)

