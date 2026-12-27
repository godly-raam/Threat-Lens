import base64
import io

import matplotlib
import matplotlib.cm as cm
import numpy as np
import torch
import torch.nn.functional as F
from PIL import Image


class NativeGradCAM:
    def __init__(self, model, target_layer):
        self.model = model
        self.target_layer = target_layer
        self.gradients = None
        self.activations = None
        self.forward_handle = target_layer.register_forward_hook(self._save_activation)
        self.backward_handle = target_layer.register_full_backward_hook(self._save_gradient)

    def _save_activation(self, module, inputs, output):
        self.activations = output.detach()

    def _save_gradient(self, module, grad_input, grad_output):
        self.gradients = grad_output[0].detach()

    def generate(self, input_tensor, target_class: int):
        self.model.zero_grad(set_to_none=True)
        output = self.model(input_tensor)
        output[0, target_class].backward()

        weights = torch.mean(self.gradients, dim=(2, 3), keepdim=True)
        cam = torch.sum(weights * self.activations, dim=1, keepdim=True)
        cam = F.relu(cam)
        cam = F.interpolate(cam, size=(224, 224), mode="bilinear", align_corners=False)
        cam_np = cam.squeeze().cpu().numpy()

        cam_min, cam_max = float(cam_np.min()), float(cam_np.max())
        if cam_max > cam_min:
            cam_np = (cam_np - cam_min) / (cam_max - cam_min)
        else:
            cam_np = np.zeros_like(cam_np)

        return cam_np

    def remove_hooks(self):
        self.forward_handle.remove()
        self.backward_handle.remove()


def generate_gradcam_base64(classifier, input_tensor, pred_idx: int, pil_image: Image.Image) -> str:
    grad_cam = NativeGradCAM(
        model=classifier.model, target_layer=classifier.model.layer4[-1]
    )
    try:
        cam_map = grad_cam.generate(input_tensor, pred_idx)
    finally:
        grad_cam.remove_hooks()

    image_resized = pil_image.resize((224, 224)).convert("RGB")
    image_array = np.asarray(image_resized, dtype=np.float32) / 255.0

    try:
        color_map = matplotlib.colormaps["jet"]
    except Exception:
        color_map = cm.get_cmap("jet")

    heatmap = color_map(cam_map)[:, :, :3]
    overlay = np.clip(0.5 * image_array + 0.5 * heatmap, 0, 1)
    cam_image = Image.fromarray((overlay * 255).astype(np.uint8))

    buffer = io.BytesIO()
    cam_image.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("utf-8")


def image_to_base64(pil_image: Image.Image) -> str:
    buffer = io.BytesIO()
    pil_image.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("utf-8")
