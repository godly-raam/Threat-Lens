import json

import torch
import torch.nn.functional as F
from PIL import Image
from torchvision import models, transforms


class MalwareClassifier:
    """ResNet-50 family classifier with a conservative confidence triage gate."""

    def __init__(
        self,
        model_path: str,
        classes_path: str,
        confidence_threshold: float = 0.70,
    ):
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.confidence_threshold = confidence_threshold

        with open(classes_path, encoding="utf-8") as class_file:
            self.classes = json.load(class_file)

        self.model = models.resnet50(weights=None)
        num_features = self.model.fc.in_features

        try:
            state_dict = torch.load(
                model_path, map_location=self.device, weights_only=True
            )
        except TypeError:  # Older PyTorch releases lack the weights_only argument.
            state_dict = torch.load(model_path, map_location=self.device)

        if "fc.0.weight" in state_dict:
            hidden_dim = state_dict["fc.0.weight"].shape[0]
            self.model.fc = torch.nn.Sequential(
                torch.nn.Linear(num_features, hidden_dim),
                torch.nn.ReLU(),
                torch.nn.Dropout(0.3),
                torch.nn.Linear(hidden_dim, len(self.classes)),
            )
        else:
            self.model.fc = torch.nn.Linear(num_features, len(self.classes))

        self.model.load_state_dict(state_dict)
        self.model.to(self.device)
        self.model.eval()

        self.transform = transforms.Compose(
            [
                transforms.Resize((224, 224)),
                transforms.ToTensor(),
                transforms.Normalize(
                    mean=[0.485, 0.456, 0.406],
                    std=[0.229, 0.224, 0.225],
                ),
            ]
        )

    def predict(self, pil_image: Image.Image):
        tensor = self.transform(pil_image).unsqueeze(0).to(self.device)

        with torch.no_grad():
            logits = self.model(tensor)
            probabilities = F.softmax(logits, dim=1)
            confidence, predicted_index = torch.max(probabilities, dim=1)
            energy = float(-torch.logsumexp(logits, dim=1).item())

        pred_idx = predicted_index.item()
        confidence_percent = confidence.item() * 100.0
        family_name = self.classes[pred_idx]

        if confidence_percent >= 80.0:
            verdict, risk_level = "HIGH-CONFIDENCE FAMILY MATCH — REVIEW", "HIGH"
        elif confidence_percent >= self.confidence_threshold * 100.0:
            verdict, risk_level = "FAMILY MATCH CANDIDATE — REVIEW", "MEDIUM"
        else:
            verdict, risk_level = "NO RELIABLE FAMILY MATCH — UNKNOWN", "UNKNOWN"

        return {
            "pred_idx": pred_idx,
            "family": family_name,
            "confidence": confidence_percent,
            "verdict": verdict,
            "risk_level": risk_level,
            "tensor": tensor,
            "energy": energy,
        }
