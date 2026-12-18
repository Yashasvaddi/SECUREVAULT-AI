"""Build the image-search models the app downloads (the "clip-models-1" GitHub release).

Source: onnx-community/CLIP-ViT-B-32-laion2B-s34B-b79K-ONNX, onnx/model.onnx (fp32), an ONNX
export of laion/CLIP-ViT-B-32-laion2B-s34B-b79K (MIT). The published fp16 file mixes float16
and float32 in its first layer and neither onnxruntime nor tract loads it, so this script:

1. splits the model into an image half and a text half (search needs only the text half);
2. stores the weights as float16 with a Cast back to float32 (half the download, fp32 maths:
   cosine 1.0000 against PyTorch);
3. fixes the input shapes tract needs: 3x224x224 images, one 77-token query.

    pip install onnx numpy
    python tools/clip_models.py path/to/model.onnx out_dir

Expected SHA-256 (also pinned in crates/sv-client/src/local_ai.rs):
    laion-clip-vit-b32-image.onnx  ea633d2e1bff2bf647d5e4a04b5fce8a157e98e7caf4a6198fd5377d16d1ae6a
    laion-clip-vit-b32-text.onnx   7eb929409af9c47468ae846400cce3f6c6e8a649f4735ff6f1c3a8b6d4f7c3ec
"""

import hashlib
import os
import sys

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper
from onnx.utils import extract_model

SOURCE_SHA256 = "2cf072dd3df318189ec5d0c0e93b7a277279c10cd7838ff5593c6d93485a790e"
PARTS = {
    "image": (["pixel_values"], ["image_embeds"]),
    "text": (["input_ids", "attention_mask"], ["text_embeds"]),
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main(src, out):
    if sha256(src) != SOURCE_SHA256:
        sys.exit("model.onnx is not the pinned source file")
    os.makedirs(out, exist_ok=True)
    for part, (inputs, outputs) in PARTS.items():
        tmp = os.path.join(out, f"{part}32.onnx")
        extract_model(src, tmp, inputs, outputs)
        m = onnx.load(tmp)
        os.remove(tmp)
        g = m.graph
        casts = []
        for init in g.initializer:
            if init.data_type == TensorProto.FLOAT and np.prod(init.dims) >= 16:
                name = init.name
                a = numpy_helper.to_array(init).astype(np.float16)
                init.CopyFrom(numpy_helper.from_array(a, name + "_w16"))
                casts.append(helper.make_node("Cast", [name + "_w16"], [name], to=TensorProto.FLOAT, name=name + "_cast"))
        for c in reversed(casts):
            g.node.insert(0, c)
        fixed = {"num_channels": 3, "height": 224, "width": 224, "sequence_length": 77}
        if part == "text":
            fixed.update(text_batch_size=1, batch_size=1)
        for v in list(g.input) + list(g.value_info) + list(g.output):
            for d in v.type.tensor_type.shape.dim:
                if d.dim_param in fixed:
                    n = fixed[d.dim_param]
                    d.ClearField("dim_param")
                    d.dim_value = n
                elif d.dim_param in ("image_batch_size", "text_batch_size"):
                    d.dim_param = "batch_size"
        dest = os.path.join(out, f"laion-clip-vit-b32-{part}.onnx")
        onnx.save(m, dest)
        print(sha256(dest), os.path.basename(dest))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
