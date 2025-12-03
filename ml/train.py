"""
Machine Learning Training Pipeline for VMI Malware Detection

This module trains ML models on extracted features from VMI observations
to detect process hollowing and other malware techniques.
"""

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (classification_report, confusion_matrix, 
                            roc_curve, auc, precision_recall_curve)
import matplotlib.pyplot as plt
import seaborn as sns
import joblib
import json
from pathlib import Path
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


class MLPipeline:
    """Complete ML pipeline for malware detection"""
    
    def __init__(self, data_path, model_dir='./models'):
        """
        Initialize ML pipeline
        
        Args:
            data_path: Path to CSV file with features
            model_dir: Directory to save trained models
        """
        self.data_path = data_path
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(exist_ok=True)
        
        self.X_train = None
        self.X_test = None
        self.y_train = None
        self.y_test = None
        self.scaler = StandardScaler()
        self.models = {}
        self.best_model = None
        self.feature_names = []
        
    def load_data(self):
        """Load and preprocess feature data"""
        logger.info(f"Loading data from {self.data_path}")
        
        try:
            df = pd.read_csv(self.data_path)
            logger.info(f"Loaded {len(df)} samples")
            
            # Separate features and labels
            # Assume columns: pid, process_name, label (or is_malicious), feature1, feature2, ...
            # Support both 'label' and 'is_malicious' column names
            label_col = None
            if 'is_malicious' in df.columns:
                label_col = 'is_malicious'
            elif 'label' in df.columns:
                label_col = 'label'
            else:
                raise ValueError("Dataset must have 'is_malicious' or 'label' column")
            
            # Drop non-feature columns
            feature_cols = [col for col in df.columns
                          if col not in ['pid', 'process_name', 'is_malicious', 'label', 'timestamp', 'process_age_seconds', 'name', 'hash', 'path']]
            
            self.feature_names = feature_cols
            X = df[feature_cols].values
            y = df[label_col].values
            
            # Check class distribution
            logger.info(f"Class distribution: Benign={np.sum(y==0)}, Malicious={np.sum(y==1)}")
            
            # Split data
            self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(
                X, y, test_size=0.3, random_state=42, stratify=y
            )
            
            # Scale features
            self.X_train = self.scaler.fit_transform(self.X_train)
            self.X_test = self.scaler.transform(self.X_test)
            
            logger.info(f"Train set: {len(self.X_train)}, Test set: {len(self.X_test)}")
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to load data: {e}")
            return False
    
    def train_random_forest(self, n_estimators=100, max_depth=10):
        """Train Random Forest classifier"""
        logger.info("Training Random Forest...")
        
        rf = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            random_state=42,
            n_jobs=-1
        )
        
        rf.fit(self.X_train, self.y_train)
        self.models['random_forest'] = rf
        
        # Cross-validation
        cv_scores = cross_val_score(rf, self.X_train, self.y_train, cv=5)
        logger.info(f"Random Forest CV Score: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
        
        return rf
    
    def train_svm(self, kernel='rbf', C=1.0):
        """Train SVM classifier"""
        logger.info("Training SVM...")
        
        svm = SVC(
            kernel=kernel,
            C=C,
            probability=True,
            random_state=42
        )
        
        svm.fit(self.X_train, self.y_train)
        self.models['svm'] = svm
        
        cv_scores = cross_val_score(svm, self.X_train, self.y_train, cv=5)
        logger.info(f"SVM CV Score: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
        
        return svm
    
    def train_neural_network(self, hidden_layers=(100, 50)):
        """Train Neural Network classifier"""
        logger.info("Training Neural Network...")
        
        nn = MLPClassifier(
            hidden_layer_sizes=hidden_layers,
            max_iter=1000,
            random_state=42,
            early_stopping=True
        )
        
        nn.fit(self.X_train, self.y_train)
        self.models['neural_network'] = nn
        
        cv_scores = cross_val_score(nn, self.X_train, self.y_train, cv=5)
        logger.info(f"Neural Network CV Score: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
        
        return nn
    
    def train_gradient_boosting(self, n_estimators=100, learning_rate=0.1):
        """Train Gradient Boosting classifier"""
        logger.info("Training Gradient Boosting...")
        
        gb = GradientBoostingClassifier(
            n_estimators=n_estimators,
            learning_rate=learning_rate,
            random_state=42
        )
        
        gb.fit(self.X_train, self.y_train)
        self.models['gradient_boosting'] = gb
        
        cv_scores = cross_val_score(gb, self.X_train, self.y_train, cv=5)
        logger.info(f"Gradient Boosting CV Score: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
        
        return gb
    
    def train_all_models(self):
        """Train all available models"""
        logger.info("Training all models...")
        
        self.train_random_forest()
        self.train_gradient_boosting()
        self.train_svm()
        self.train_neural_network()
        
        logger.info(f"Trained {len(self.models)} models")
    
    def evaluate_model(self, model_name):
        """Evaluate a specific model"""
        if model_name not in self.models:
            logger.error(f"Model {model_name} not found")
            return None
        
        model = self.models[model_name]
        y_pred = model.predict(self.X_test)
        y_prob = model.predict_proba(self.X_test)[:, 1] if hasattr(model, 'predict_proba') else None
        
        logger.info(f"\n=== {model_name.upper()} Results ===")
        logger.info(f"\n{classification_report(self.y_test, y_pred, target_names=['Benign', 'Malicious'])}")
        
        # Calculate metrics
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
        
        metrics = {
            'accuracy': accuracy_score(self.y_test, y_pred),
            'precision': precision_score(self.y_test, y_pred),
            'recall': recall_score(self.y_test, y_pred),
            'f1_score': f1_score(self.y_test, y_pred)
        }
        
        if y_prob is not None:
            fpr, tpr, _ = roc_curve(self.y_test, y_prob)
            metrics['auc_roc'] = auc(fpr, tpr)
        
        logger.info(f"Metrics: {metrics}")
        
        return metrics
    
    def evaluate_all_models(self):
        """Evaluate all trained models"""
        results = {}

        for model_name in self.models:
            results[model_name] = self.evaluate_model(model_name)

        # Store results for later use
        self.results = results

        # Find best model
        best_f1 = 0
        for model_name, metrics in results.items():
            if metrics and metrics['f1_score'] > best_f1:
                best_f1 = metrics['f1_score']
                self.best_model = model_name

        logger.info(f"\nBest model: {self.best_model} (F1={best_f1:.4f})")

        return results
    
    def plot_confusion_matrix(self, model_name, save_path=None):
        """Plot confusion matrix"""
        if model_name not in self.models:
            return
        
        model = self.models[model_name]
        y_pred = model.predict(self.X_test)
        cm = confusion_matrix(self.y_test, y_pred)
        
        plt.figure(figsize=(8, 6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                   xticklabels=['Benign', 'Malicious'],
                   yticklabels=['Benign', 'Malicious'])
        plt.title(f'Confusion Matrix - {model_name}')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
            logger.info(f"Saved confusion matrix to {save_path}")
        else:
            plt.show()
        
        plt.close()
    
    def plot_roc_curve(self, save_path=None):
        """Plot ROC curves for all models"""
        plt.figure(figsize=(10, 8))
        
        for model_name, model in self.models.items():
            if hasattr(model, 'predict_proba'):
                y_prob = model.predict_proba(self.X_test)[:, 1]
                fpr, tpr, _ = roc_curve(self.y_test, y_prob)
                roc_auc = auc(fpr, tpr)
                
                plt.plot(fpr, tpr, label=f'{model_name} (AUC = {roc_auc:.3f})')
        
        plt.plot([0, 1], [0, 1], 'k--', label='Random')
        plt.xlim([0.0, 1.0])
        plt.ylim([0.0, 1.05])
        plt.xlabel('False Positive Rate')
        plt.ylabel('True Positive Rate')
        plt.title('ROC Curves - All Models')
        plt.legend(loc='lower right')
        plt.grid(alpha=0.3)
        
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
            logger.info(f"Saved ROC curve to {save_path}")
        else:
            plt.show()
        
        plt.close()
    
    def plot_feature_importance(self, model_name='random_forest', top_n=20, save_path=None):
        """Plot feature importance"""
        if model_name not in self.models:
            return
        
        model = self.models[model_name]
        
        if hasattr(model, 'feature_importances_'):
            importances = model.feature_importances_
            indices = np.argsort(importances)[::-1][:top_n]
            
            plt.figure(figsize=(10, 8))
            plt.barh(range(top_n), importances[indices])
            plt.yticks(range(top_n), [self.feature_names[i] if i < len(self.feature_names) 
                                     else f'feature_{i}' for i in indices])
            plt.xlabel('Importance')
            plt.title(f'Top {top_n} Feature Importances - {model_name}')
            plt.gca().invert_yaxis()
            
            if save_path:
                plt.savefig(save_path, dpi=300, bbox_inches='tight')
                logger.info(f"Saved feature importance to {save_path}")
            else:
                plt.show()
            
            plt.close()
    
    def save_models(self):
        """Save all trained models"""
        for model_name, model in self.models.items():
            model_path = self.model_dir / f"{model_name}.pkl"
            joblib.dump(model, model_path)
            logger.info(f"Saved {model_name} to {model_path}")
        
        # Save scaler
        scaler_path = self.model_dir / "scaler.pkl"
        joblib.dump(self.scaler, scaler_path)
        logger.info(f"Saved scaler to {scaler_path}")
        
        # Save metadata with model metrics
        metadata = {
            'feature_names': self.feature_names,
            'best_model': self.best_model,
            'num_features': len(self.feature_names),
            'total_samples': len(self.X_train) + len(self.X_test),
            'train_samples': len(self.X_train),
            'test_samples': len(self.X_test),
            'models': {}
        }

        # Add metrics for each model
        for name, model in self.models.items():
            if hasattr(self, 'results') and name in self.results:
                metadata['models'][name] = self.results[name]

        metadata_path = self.model_dir / "metadata.json"
        with open(metadata_path, 'w') as f:
            json.dump(metadata, f, indent=2)
        logger.info(f"Saved metadata to {metadata_path}")
    
    def load_model(self, model_name):
        """Load a trained model"""
        model_path = self.model_dir / f"{model_name}.pkl"
        
        if not model_path.exists():
            logger.error(f"Model file not found: {model_path}")
            return None
        
        model = joblib.load(model_path)
        self.models[model_name] = model
        logger.info(f"Loaded {model_name} from {model_path}")
        
        return model
    
    def predict(self, features, model_name=None):
        """Make prediction on new features"""
        if model_name is None:
            model_name = self.best_model
        
        if model_name not in self.models:
            logger.error(f"Model {model_name} not available")
            return None
        
        # Scale features
        features_scaled = self.scaler.transform(features.reshape(1, -1))
        
        # Predict
        model = self.models[model_name]
        prediction = model.predict(features_scaled)[0]
        
        if hasattr(model, 'predict_proba'):
            probability = model.predict_proba(features_scaled)[0]
            return prediction, probability
        
        return prediction, None


def main():
    """Main training pipeline"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Train ML models for malware detection')
    parser.add_argument('--data', required=True, help='Path to feature CSV file')
    parser.add_argument('--model-dir', default='./models', help='Directory to save models')
    parser.add_argument('--figures-dir', default='../paper/figures', help='Directory to save figures')
    args = parser.parse_args()
    
    # Create figures directory
    figures_dir = Path(args.figures_dir)
    figures_dir.mkdir(parents=True, exist_ok=True)
    
    # Initialize pipeline
    pipeline = MLPipeline(args.data, args.model_dir)
    
    # Load data
    if not pipeline.load_data():
        logger.error("Failed to load data")
        return
    
    # Train all models
    pipeline.train_all_models()
    
    # Evaluate
    results = pipeline.evaluate_all_models()
    
    # Generate plots
    pipeline.plot_roc_curve(save_path=figures_dir / 'roc_curve.png')
    pipeline.plot_confusion_matrix('random_forest', save_path=figures_dir / 'confusion_matrix_rf.png')
    pipeline.plot_feature_importance(save_path=figures_dir / 'feature_importance.png')
    
    # Save models
    pipeline.save_models()
    
    logger.info("\nTraining complete!")


if __name__ == '__main__':
    main()
