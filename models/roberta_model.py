import logging
import os
import numpy as np
import onnxruntime as ort
from transformers import RobertaTokenizer

logger = logging.getLogger(__name__)

# Absolute paths, resolved from THIS FILE rather than the working directory.
# The ONNX export below is the same six-class RoBERTa weights that were previously
# loaded from best_roberta_model.pth through PyTorch. ONNX Runtime is used at serve
# time because its DLLs are code-signed and pass Windows Smart App Control.
MODEL_DIR = os.path.dirname(os.path.abspath(__file__))
ONNX_MODEL_PATH = os.path.join(MODEL_DIR, 'roberta_model.onnx')
DEFAULT_MODEL_PATH = ONNX_MODEL_PATH
TOKENIZER_CACHE = os.path.join(MODEL_DIR, 'tokenizer_cache')

CATEGORY_NAMES = {
    0: 'spam', 1: 'legitimate', 2: 'promotion',
    3: 'malware', 4: 'newsletter', 5: 'phishing'
}

DISPLAY_NAMES = {
    0: 'Spam', 1: 'Not Spam', 2: 'Promotion',
    3: 'Malware', 4: 'Newsletter', 5: 'Phishing'
}


class _Device:
    """Small stand-in so callers that check .device.type keep working."""
    def __init__(self, kind):
        self.type = kind


def _softmax(values):
    shifted = values - np.max(values, axis=1, keepdims=True)
    exp = np.exp(shifted)
    return exp / np.sum(exp, axis=1, keepdims=True)


class RobertaModel:
    # 384, matching the 320-token training ceiling with headroom for the
    # serving-time word cap. app.py hands this model up to MODEL_INPUT_MAX_WORDS
    # = 200 words, which measures at 232 tokens at the median tokens/word in the
    # corpus and 349 at the worst observed ratio.
    def __init__(self, model_path=DEFAULT_MODEL_PATH, max_len=384):
        self.max_len = max_len
        self.model = None
        self.session = None
        self.tokenizer = None
        self.is_loaded = False
        self.load_error = None
        self.device = _Device('cpu')
        self._load(model_path)

    def _load(self, model_path):
        try:
            if os.path.exists(TOKENIZER_CACHE):
                self.tokenizer = RobertaTokenizer.from_pretrained(TOKENIZER_CACHE)
            else:
                self.tokenizer = RobertaTokenizer.from_pretrained('roberta-base', local_files_only=True)

            if not os.path.exists(model_path):
                raise FileNotFoundError('ONNX model missing: %s' % model_path)

            providers = ['CPUExecutionProvider']
            if 'DmlExecutionProvider' in ort.get_available_providers():
                providers.insert(0, 'DmlExecutionProvider')
            self.session = ort.InferenceSession(model_path, providers=providers)
            self.model = self.session
            self.device = _Device('cuda' if providers[0] == 'DmlExecutionProvider' else 'cpu')
            self.is_loaded = True
            logger.info('RoBERTa ONNX loaded with providers: %s', providers)
        except Exception as e:
            self.load_error = str(e)
            self.is_loaded = False
            logger.error(
                "RoBERTa FAILED TO LOAD (%s). Scans will fall back to the "
                "ensemble alone, which is ~10%% of the intended model. "
                "weights=%s tokenizer=%s error=%s",
                type(e).__name__, model_path, TOKENIZER_CACHE, e)

    def _run(self, encoding):
        inputs = {
            'input_ids': np.asarray(encoding['input_ids'], dtype=np.int64),
            'attention_mask': np.asarray(encoding['attention_mask'], dtype=np.int64),
        }
        probs = self.session.run(['logits'], inputs)[0]
        return _softmax(probs)

    def predict(self, text):
        if not self.is_loaded:
            return {'category': 'unknown', 'label': -1, 'confidence': 0.0, 'error': 'Model not loaded'}
        try:
            probs = self._run(self._tokenize(text))
            pred = int(np.argmax(probs[0]))
            return {
                'category': CATEGORY_NAMES[pred],
                'label': pred,
                'confidence': float(probs[0][pred]),
                'category_name': DISPLAY_NAMES[pred]
            }
        except Exception as e:
            return {'category': 'unknown', 'label': -1, 'confidence': 0.0, 'error': str(e)}

    def predict_proba(self, text):
        if not self.is_loaded:
            return None
        try:
            probs = self._run(self._tokenize(text))
            return {CATEGORY_NAMES[i]: float(probs[0][i]) for i in range(6)}
        except Exception as exc:
            logger.warning('RoBERTa inference failed: %s', exc)
            return None

    def predict_batch(self, texts, batch_size=None):
        results = []
        if batch_size is None:
            batch_size = 16 if self.device.type == 'cuda' else 4

        for i in range(0, len(texts), batch_size):
            batch = texts[i:i+batch_size]
            probs = self._run(self._tokenize(batch))
            for j in range(len(batch)):
                pred = int(np.argmax(probs[j]))
                results.append({
                    'category': CATEGORY_NAMES[pred],
                    'label': pred,
                    'confidence': float(probs[j][pred]),
                    'category_name': DISPLAY_NAMES[pred]
                })
        return results

    def predict_proba_batch(self, texts, batch_size=None):
        if not self.is_loaded:
            return None

        results = []
        if batch_size is None:
            batch_size = 16 if self.device.type == 'cuda' else 4

        try:
            for i in range(0, len(texts), batch_size):
                batch = texts[i:i+batch_size]
                probs = self._run(self._tokenize(batch))
                for j in range(len(batch)):
                    results.append({CATEGORY_NAMES[k]: float(probs[j][k]) for k in range(6)})
        except Exception as exc:
            logger.warning('RoBERTa batch inference failed: %s', exc)
            return None

        return results

    def _tokenize(self, text_or_texts):
        """Tokenise with numpy output and dynamic padding to the longest row."""
        return self.tokenizer(
            text_or_texts, add_special_tokens=True, max_length=self.max_len,
            padding=True, truncation=True, return_tensors='np'
        )


_singleton = None


def get_roberta_model():
    global _singleton
    if _singleton is None:
        _singleton = RobertaModel()
    return _singleton
