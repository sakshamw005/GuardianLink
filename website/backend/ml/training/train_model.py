import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
import json
import os

DATA_PATH = os.path.join(os.path.dirname(__file__), '../data/training_dataset.csv')
MODEL_DIR = os.path.join(os.path.dirname(__file__), '../models/url_classifier')
os.makedirs(MODEL_DIR, exist_ok=True)

def serialize_decision_tree(tree_model, feature_names):
    tree = tree_model.tree_
    left = tree.children_left
    right = tree.children_right
    threshold = tree.threshold
    feature = tree.feature
    value = tree.value

    def recurse(node):
        if left[node] == -1 and right[node] == -1:
            # Normalize class counts to probabilities
            counts = value[node][0]
            total = float(sum(counts))
            probs = [float(c / total) if total > 0 else 0.0 for c in counts]
            return {"leaf": probs}
        else:
            return {
                "split": feature_names[feature[node]],
                "threshold": float(threshold[node]),
                "yes": recurse(left[node]), # left child (condition is true: feature <= threshold)
                "no": recurse(right[node])  # right child (condition is false: feature > threshold)
            }
            
    return recurse(0)

def main():
    if not os.path.exists(DATA_PATH):
        print(f"❌ Dataset not found at {DATA_PATH}. Run scripts/buildDataset.js first!")
        return

    print("Loading dataset...")
    df = pd.read_csv(DATA_PATH)
    print(f"Loaded {len(df)} samples.")
    print("Label distribution:\n", df['label'].value_counts())

    # Features and labels
    X = df.drop('label', axis=1)
    y = df['label']
    feature_names = X.columns.tolist()

    # Train/Test Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("\nTraining RandomForestClassifier...")
    # 50 trees is plenty for accurate local classification without making the JSON file too large
    model = RandomForestClassifier(
        n_estimators=50,
        max_depth=12,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_train, y_train)

    # Evaluation
    print("\nEvaluating model...")
    y_pred = model.predict(X_test)
    label_names = {0: 'safe', 1: 'phishing', 2: 'malware'}
    present_labels = sorted(y.unique().tolist())
    print(classification_report(
        y_test,
        y_pred,
        labels=present_labels,
        target_names=[label_names[l] for l in present_labels]
    ))
    print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred, labels=present_labels))

    # Feature Importance
    importances = model.feature_importances_
    importance_dict = {name: float(imp) for name, imp in zip(feature_names, importances)}
    sorted_importance = sorted(importance_dict.items(), key=lambda x: x[1], reverse=True)
    print("\nTop 10 features:")
    for feat, imp in sorted_importance[:10]:
        print(f"  {feat}: {imp:.4f}")

    # Serialize trees
    print("\nSerializing model trees to JSON...")
    serialized_trees = []
    for estimator in model.estimators_:
        serialized_trees.append(serialize_decision_tree(estimator, feature_names))

    # Save serialized model
    model_json_path = os.path.join(MODEL_DIR, 'model.json')
    with open(model_json_path, 'w') as f:
        json.dump(serialized_trees, f, indent=2)
    print(f"✓ Saved serialized model to {model_json_path}")

    # Save metadata
    metadata = {
        "feature_names": feature_names,
        "num_classes": 3,
        "class_labels": ["safe", "phishing", "malware"],
        "num_trees": len(serialized_trees),
        "test_accuracy": float(model.score(X_test, y_test)),
        "feature_importance": importance_dict
    }
    metadata_json_path = os.path.join(MODEL_DIR, 'metadata.json')
    with open(metadata_json_path, 'w') as f:
        json.dump(metadata, f, indent=2)
    print(f"✓ Saved metadata to {metadata_json_path}")

if __name__ == "__main__":
    main()
