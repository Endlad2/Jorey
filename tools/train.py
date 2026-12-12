"""Train and export a deterministic sklearn classifier for Jorey's 30 profiles."""
import hashlib
import json
from pathlib import Path

import numpy as np
import sklearn
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parents[1]
samples = np.array([
    list(hashlib.sha256(f"jorey-training-v1:{i}".encode()).digest()[:2])
    for i in range(20_000)
])
# Synthetic labels allocate equal seed space to 3 media types and 10
# layouts per type. This is profile assignment, not network prediction.
labels = (samples[:, 0] * 3 // 256) * 10 + samples[:, 1] * 10 // 256
x_train, x_test, y_train, y_test = train_test_split(
    samples, labels, test_size=0.25, random_state=17, stratify=labels
)
model = DecisionTreeClassifier(random_state=17).fit(x_train, y_train)
score = model.score(x_test, y_test)
assert score >= 0.995
model.fit(samples, labels)
grid = np.indices((256, 256)).reshape(2, -1).T
expected = (grid[:, 0] * 3 // 256) * 10 + grid[:, 1] * 10 // 256
assert np.array_equal(model.predict(grid), expected)
tree = model.tree_
artifact = {
    "estimator": "sklearn.tree.DecisionTreeClassifier",
    "sklearn_version": sklearn.__version__,
    "samples": len(samples),
    "holdout_accuracy": score,
    "nodes": [
        [int(tree.feature[i]), float(tree.threshold[i]),
         int(tree.children_left[i]), int(tree.children_right[i]),
         int(model.classes_[np.argmax(tree.value[i, 0])])]
        for i in range(tree.node_count)
    ],
}
(ROOT / "assets" / "selector.json").write_text(json.dumps(artifact, indent=2) + "\n")
print(f"{tree.node_count} nodes, accuracy {score:.2%}, all 65536 feature pairs verified")
