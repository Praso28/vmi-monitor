#!/usr/bin/env python3
"""
Complete ML Training and Evaluation Pipeline
Produces publication-ready results with all metrics
"""

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    classification_report, confusion_matrix,
    accuracy_score, precision_score, recall_score, f1_score,
    roc_curve, auc, precision_recall_curve, average_precision_score
)
import matplotlib.pyplot as plt
import seaborn as sns
import joblib
import json
from pathlib import Path
import argparse
import warnings
warnings.filterwarnings('ignore')

# Set style
sns.set_style('whitegrid')
plt.rcParams['figure.figsize'] = (10, 6)
plt.rcParams['font.size'] = 10

class MLPipeline:
    """Complete ML Pipeline for Malware Detection"""
    
    def __init__(self, data_path, output_dir='./results'):
        self.data_path = data_path
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        # Create subdirectories
        (self.output_dir / 'models').mkdir(exist_ok=True)
        (self.output_dir / 'figures').mkdir(exist_ok=True)
        (self.output_dir / 'tables').mkdir(exist_ok=True)
        
        self.X_train = None
        self.X_test = None
        self.y_train = None
        self.y_test = None
        self.feature_names = None
        self.scaler = None
        
        self.models = {}
        self.results = {}
    
    def load_data(self):
        """Load and preprocess data"""
        print("[*] Loading data from:", self.data_path)
        
        df = pd.read_csv(self.data_path)
        print(f"[+] Loaded {len(df)} samples")
        
        # Check label column
        if 'label' not in df.columns and 'is_malicious' in df.columns:
            df['label'] = df['is_malicious'].map({0: 'benign', 1: 'malicious'})
        
        # Convert labels to binary
        if df['label'].dtype == 'object':
            df['label_binary'] = (df['label'] == 'malicious').astype(int)
        else:
            df['label_binary'] = df['label']
        
        print(f"[+] Benign samples: {(df['label_binary'] == 0).sum()}")
        print(f"[+] Malicious samples: {(df['label_binary'] == 1).sum()}")
        
        # Select feature columns (exclude metadata)
        exclude_cols = ['pid', 'process_name', 'label', 'malware_type', 'label_binary', 'timestamp']
        feature_cols = [col for col in df.columns if col not in exclude_cols]
        
        print(f"[+] Using {len(feature_cols)} features")
        
        X = df[feature_cols].values
        y = df['label_binary'].values
        self.feature_names = feature_cols
        
        # Handle missing/inf values
        X = np.nan_to_num(X, nan=0.0, posinf=1e10, neginf=-1e10)
        
        # Split data
        self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(
            X, y, test_size=0.3, random_state=42, stratify=y
        )
        
        print(f"[+] Train set: {len(self.X_train)} samples")
        print(f"[+] Test set: {len(self.X_test)} samples")
        
        # Scale features
        self.scaler = StandardScaler()
        self.X_train = self.scaler.fit_transform(self.X_train)
        self.X_test = self.scaler.transform(self.X_test)
        
        # Save scaler
        joblib.dump(self.scaler, self.output_dir / 'models' / 'scaler.pkl')
        print("[+] Saved scaler")
    
    def train_models(self):
        """Train all models"""
        print("\n[*] Training models...")
        
        # Define models
        model_configs = {
            'Random Forest': RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                n_jobs=-1
            ),
            'SVM': SVC(
                kernel='rbf',
                probability=True,
                random_state=42
            ),
            'Neural Network': MLPClassifier(
                hidden_layer_sizes=(100, 50),
                max_iter=500,
                random_state=42
            ),
            'Gradient Boosting': GradientBoostingClassifier(
                n_estimators=100,
                max_depth=5,
                random_state=42
            )
        }
        
        # Train each model
        for name, model in model_configs.items():
            print(f"\n[*] Training {name}...")
            
            model.fit(self.X_train, self.y_train)
            self.models[name] = model
            
            # Save model
            model_path = self.output_dir / 'models' / f'{name.replace(" ", "_").lower()}.pkl'
            joblib.dump(model, model_path)
            print(f"[+] Saved {name} to {model_path}")
        
        print("\n[+] All models trained!")
    
    def evaluate_models(self):
        """Evaluate all models with comprehensive metrics"""
        print("\n[*] Evaluating models...")
        
        for name, model in self.models.items():
            print(f"\n{'='*60}")
            print(f"Evaluating: {name}")
            print('='*60)
            
            # Predictions
            y_pred = model.predict(self.X_test)
            y_pred_proba = model.predict_proba(self.X_test)[:, 1] if hasattr(model, 'predict_proba') else y_pred
            
            # Calculate metrics
            accuracy = accuracy_score(self.y_test, y_pred)
            precision = precision_score(self.y_test, y_pred, zero_division=0)
            recall = recall_score(self.y_test, y_pred, zero_division=0)
            f1 = f1_score(self.y_test, y_pred, zero_division=0)
            
            # Cross-validation score
            cv_scores = cross_val_score(model, self.X_train, self.y_train, cv=5, scoring='f1')
            
            # Store results
            self.results[name] = {
                'accuracy': accuracy,
                'precision': precision,
                'recall': recall,
                'f1_score': f1,
                'cv_mean': cv_scores.mean(),
                'cv_std': cv_scores.std(),
                'y_pred': y_pred,
                'y_pred_proba': y_pred_proba
            }
            
            # Print results
            print(f"Accuracy:  {accuracy:.4f}")
            print(f"Precision: {precision:.4f}")
            print(f"Recall:    {recall:.4f}")
            print(f"F1-Score:  {f1:.4f}")
            print(f"CV F1:     {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
            
            # Classification report
            print("\nClassification Report:")
            print(classification_report(self.y_test, y_pred, target_names=['Benign', 'Malicious'], zero_division=0))
    
    def generate_confusion_matrices(self):
        """Generate confusion matrix plots"""
        print("\n[*] Generating confusion matrices...")
        
        n_models = len(self.models)
        fig, axes = plt.subplots(2, 2, figsize=(12, 10))
        axes = axes.ravel()
        
        for idx, (name, model) in enumerate(self.models.items()):
            y_pred = self.results[name]['y_pred']
            cm = confusion_matrix(self.y_test, y_pred)
            
            sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=axes[idx],
                       xticklabels=['Benign', 'Malicious'],
                       yticklabels=['Benign', 'Malicious'])
            axes[idx].set_title(f'{name}\n(F1: {self.results[name]["f1_score"]:.3f})')
            axes[idx].set_ylabel('True Label')
            axes[idx].set_xlabel('Predicted Label')
        
        plt.tight_layout()
        output_path = self.output_dir / 'figures' / 'confusion_matrices.png'
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        print(f"[+] Saved confusion matrices to {output_path}")
        plt.close()
    
    def generate_roc_curves(self):
        """Generate ROC curve plots"""
        print("\n[*] Generating ROC curves...")
        
        plt.figure(figsize=(10, 8))
        
        for name in self.models.keys():
            y_pred_proba = self.results[name]['y_pred_proba']
            fpr, tpr, _ = roc_curve(self.y_test, y_pred_proba)
            roc_auc = auc(fpr, tpr)
            
            self.results[name]['auc'] = roc_auc
            
            plt.plot(fpr, tpr, label=f'{name} (AUC = {roc_auc:.3f})', linewidth=2)
        
        plt.plot([0, 1], [0, 1], 'k--', label='Random (AUC = 0.500)', linewidth=1)
        plt.xlim([0.0, 1.0])
        plt.ylim([0.0, 1.05])
        plt.xlabel('False Positive Rate', fontsize=12)
        plt.ylabel('True Positive Rate', fontsize=12)
        plt.title('ROC Curves - Malware Detection', fontsize=14, fontweight='bold')
        plt.legend(loc='lower right', fontsize=10)
        plt.grid(True, alpha=0.3)
        
        output_path = self.output_dir / 'figures' / 'roc_curves.png'
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        print(f"[+] Saved ROC curves to {output_path}")
        plt.close()
    
    def generate_feature_importance(self):
        """Generate feature importance plot for Random Forest"""
        print("\n[*] Generating feature importance...")
        
        if 'Random Forest' not in self.models:
            print("[-] Random Forest not trained, skipping feature importance")
            return
        
        model = self.models['Random Forest']
        importances = model.feature_importances_
        indices = np.argsort(importances)[-20:]  # Top 20 features
        
        plt.figure(figsize=(10, 8))
        plt.barh(range(len(indices)), importances[indices], color='steelblue')
        plt.yticks(range(len(indices)), [self.feature_names[i] for i in indices])
        plt.xlabel('Feature Importance', fontsize=12)
        plt.title('Top 20 Features - Random Forest', fontsize=14, fontweight='bold')
        plt.tight_layout()
        
        output_path = self.output_dir / 'figures' / 'feature_importance.png'
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        print(f"[+] Saved feature importance to {output_path}")
        plt.close()
    
    def generate_results_table(self):
        """Generate LaTeX table of results"""
        print("\n[*] Generating results table...")
        
        latex = "\\begin{table}[h]\n"
        latex += "\\centering\n"
        latex += "\\caption{Model Performance Comparison}\n"
        latex += "\\label{tab:results}\n"
        latex += "\\begin{tabular}{lcccccc}\n"
        latex += "\\hline\n"
        latex += "Model & Accuracy & Precision & Recall & F1-Score & AUC & CV F1 \\\\\n"
        latex += "\\hline\n"
        
        for name in self.models.keys():
            r = self.results[name]
            latex += f"{name} & "
            latex += f"{r['accuracy']:.3f} & "
            latex += f"{r['precision']:.3f} & "
            latex += f"{r['recall']:.3f} & "
            latex += f"{r['f1_score']:.3f} & "
            latex += f"{r.get('auc', 0):.3f} & "
            latex += f"{r['cv_mean']:.3f} $\\pm$ {r['cv_std']:.3f} \\\\\n"
        
        latex += "\\hline\n"
        latex += "\\end{tabular}\n"
        latex += "\\end{table}\n"
        
        output_path = self.output_dir / 'tables' / 'results.tex'
        with open(output_path, 'w') as f:
            f.write(latex)
        print(f"[+] Saved LaTeX table to {output_path}")
        
        # Also save as CSV
        df_results = pd.DataFrame(self.results).T
        csv_path = self.output_dir / 'tables' / 'results.csv'
        df_results.to_csv(csv_path)
        print(f"[+] Saved CSV table to {csv_path}")
    
    def save_summary(self):
        """Save JSON summary of results"""
        summary = {
            'dataset': str(self.data_path),
            'num_features': len(self.feature_names),
            'train_samples': len(self.X_train),
            'test_samples': len(self.X_test),
            'models': {}
        }
        
        for name, results in self.results.items():
            summary['models'][name] = {
                'accuracy': float(results['accuracy']),
                'precision': float(results['precision']),
                'recall': float(results['recall']),
                'f1_score': float(results['f1_score']),
                'auc': float(results.get('auc', 0)),
                'cv_mean': float(results['cv_mean']),
                'cv_std': float(results['cv_std'])
            }
        
        output_path = self.output_dir / 'summary.json'
        with open(output_path, 'w') as f:
            json.dump(summary, f, indent=2)
        print(f"\n[+] Saved summary to {output_path}")
    
    def run(self):
        """Run complete pipeline"""
        print("\n" + "="*60)
        print("VMI Monitor - ML Training & Evaluation Pipeline")
        print("="*60 + "\n")
        
        self.load_data()
        self.train_models()
        self.evaluate_models()
        self.generate_confusion_matrices()
        self.generate_roc_curves()
        self.generate_feature_importance()
        self.generate_results_table()
        self.save_summary()
        
        print("\n" + "="*60)
        print("Pipeline Complete!")
        print("="*60)
        print(f"\nResults saved to: {self.output_dir}")
        print(f"  - Models: {self.output_dir / 'models'}")
        print(f"  - Figures: {self.output_dir / 'figures'}")
        print(f"  - Tables: {self.output_dir / 'tables'}")
        print("\n")

def main():
    parser = argparse.ArgumentParser(description='ML Training and Evaluation Pipeline')
    parser.add_argument('--data', required=True, help='Path to CSV data file')
    parser.add_argument('--output', default='./ml/results', help='Output directory')
    
    args = parser.parse_args()
    
    pipeline = MLPipeline(args.data, args.output)
    pipeline.run()

if __name__ == '__main__':
    main()
