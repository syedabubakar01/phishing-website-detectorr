import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

df = pd.read_csv("dataset/phishing.csv")

# Remove URL column
X = df.drop(columns=["url", "status"])

# Target
y = df["status"]

print("Features:", len(X.columns))

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

model = RandomForestClassifier(
    n_estimators=500,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

pred = model.predict(X_test)

print("\nAccuracy:", accuracy_score(y_test, pred))
print("\nClassification Report:")
print(classification_report(y_test, pred))

joblib.dump(model, "model.pkl")
joblib.dump(X.columns.tolist(), "feature_names.pkl")

print("\nSaved model.pkl")
print("Saved feature_names.pkl")