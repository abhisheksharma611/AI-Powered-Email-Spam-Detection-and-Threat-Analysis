"""Evaluate the deployed ONNX RoBERTa and sklearn ensemble paths.

Training still uses PyTorch, but serving and this evaluator do not. Every row is
shaped through utils.gmail_client.prepare_for_model at the serving word cap, then
scored by the same branch and body-guard code used by models.predictor.
"""
import argparse
import os
from pathlib import Path
import sys
import time


MODEL_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = MODEL_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Predictor's transitive imports may initialise Flask-SQLAlchemy. Keep direct
# evaluator runs off the live database; pytest already supplies its own scratch
# URL before importing this module.
os.environ.setdefault('DATABASE_URL', 'sqlite:///:memory:')

from utils.gmail_client import MODEL_INPUT_MAX_WORDS, prepare_for_model  # noqa: E402


TEST_SET_PATH = MODEL_DIR / 'test_set.csv'
ONNX_MODEL_PATH = MODEL_DIR / 'roberta_model.onnx'
ENSEMBLE_MODEL_PATH = MODEL_DIR / 'ensemble_model.joblib'
VECTORIZER_PATH = MODEL_DIR / 'vectorizer.joblib'
ENCODER_PATH = MODEL_DIR / 'encoder.joblib'

CATEGORY_NAMES = {
    0: 'spam', 1: 'legitimate', 2: 'promotion',
    3: 'malware', 4: 'newsletter', 5: 'phishing',
}
DISPLAY_NAMES = {
    0: 'Spam', 1: 'Not Spam', 2: 'Promotion',
    3: 'Malware', 4: 'Newsletter', 5: 'Phishing',
}
CATEGORY_IDS = {name: label for label, name in CATEGORY_NAMES.items()}
CATEGORY_ORDER = [DISPLAY_NAMES[label] for label in range(6)]


def print_header(title):
    print('\n' + '=' * 70)
    print(title)
    print('=' * 70)


def _sender_values(df):
    import pandas as pd
    if 'sender_email' not in df.columns:
        return [None] * len(df)
    return [None if pd.isna(value) else value for value in df['sender_email']]


def prepare_texts(df, include_sender=True):
    """Build exactly the strings the deployed predictor receives."""
    senders = _sender_values(df) if include_sender else [None] * len(df)
    return [
        prepare_for_model(str(raw), MODEL_INPUT_MAX_WORDS, sender=sender)
        for raw, sender in zip(df['text'].values, senders)
    ]


def _require_branch(probabilities, count, branch):
    if probabilities is None or len(probabilities) != count:
        raise RuntimeError(
            'Evaluation requires both classifier branches; '
            f'{branch} returned no complete probabilities for {count} holdout rows')
    return probabilities


def predict_frame(df, predictor, include_sender=True):
    """Return production predictions plus both real branch outputs for a frame.

    A missing branch is an error, not a degraded measurement: the gate reports
    the fixed 90:10 deployed fusion, never a single-source fallback.
    """
    texts = prepare_texts(df, include_sender=include_sender)
    roberta = _require_branch(
        predictor._get_roberta_probs_batch(texts), len(texts), 'RoBERTa ONNX')
    ensemble = _require_branch(
        predictor._get_ensemble_probs_batch(texts), len(texts), 'Ensemble')
    if any(item is None for item in roberta + ensemble):
        raise RuntimeError('Evaluation requires both classifier branches for every row')

    results = [
        predictor._build_prediction(text, roberta_probs, ensemble_probs)
        for text, roberta_probs, ensemble_probs in zip(texts, roberta, ensemble)
    ]
    return {
        'texts': texts,
        'labels': df['label'].astype(int).tolist(),
        'results': results,
        'roberta_probabilities': roberta,
        'ensemble_probabilities': ensemble,
        'branch_predictions': {
            'roberta': [max(item, key=item.get) for item in roberta],
            'ensemble': [max(item, key=item.get) for item in ensemble],
        },
        'raw_fused_categories': [
            max(item['probabilities'], key=item['probabilities'].get)
            for item in results
        ],
    }


def _metric_payload(y_true, y_pred):
    from sklearn.metrics import (
        accuracy_score, f1_score, precision_score, recall_score,
    )
    true_ids = [CATEGORY_IDS[value] for value in y_true]
    pred_ids = [CATEGORY_IDS[value] for value in y_pred]
    return {
        'accuracy': float(accuracy_score(true_ids, pred_ids)),
        'precision_macro': float(precision_score(
            true_ids, pred_ids, average='macro', zero_division=0)),
        'precision_weighted': float(precision_score(
            true_ids, pred_ids, average='weighted', zero_division=0)),
        'recall_macro': float(recall_score(
            true_ids, pred_ids, average='macro', zero_division=0)),
        'recall_weighted': float(recall_score(
            true_ids, pred_ids, average='weighted', zero_division=0)),
        'f1_macro': float(f1_score(
            true_ids, pred_ids, average='macro', zero_division=0)),
        'f1_weighted': float(f1_score(
            true_ids, pred_ids, average='weighted', zero_division=0)),
    }


def print_metrics(y_true, y_pred, model_name):
    from sklearn.metrics import classification_report, confusion_matrix
    metrics = _metric_payload(y_true, y_pred)
    true_ids = [CATEGORY_IDS[value] for value in y_true]
    pred_ids = [CATEGORY_IDS[value] for value in y_pred]

    print(f'\n  Accuracy:           {metrics["accuracy"]:.4f} '
          f'({metrics["accuracy"] * 100:.2f}%)')
    print(f'  Precision (macro):  {metrics["precision_macro"]:.4f}')
    print(f'  Precision (wtd):    {metrics["precision_weighted"]:.4f}')
    print(f'  Recall (macro):     {metrics["recall_macro"]:.4f}')
    print(f'  Recall (wtd):       {metrics["recall_weighted"]:.4f}')
    print(f'  F1 Score (macro):   {metrics["f1_macro"]:.4f}')
    print(f'  F1 Score (weighted):{metrics["f1_weighted"]:.4f}')

    print('\n  Confusion Matrix:')
    print('  ' + '-' * 55)
    print('          ' + ' '.join(f'{name[:5]:>5}' for name in CATEGORY_ORDER))
    for label, row in enumerate(confusion_matrix(
            true_ids, pred_ids, labels=list(range(6)))):
        print(f'  {DISPLAY_NAMES[label]:>10} ' + ' '.join(f'{value:>5}' for value in row))

    print('\n  Per-Class Report:')
    print(classification_report(
        true_ids, pred_ids, labels=list(range(6)),
        target_names=CATEGORY_ORDER, zero_division=0))
    return metrics


def _load_predictor(predictor):
    if predictor is not None:
        return predictor
    # Lazy import keeps metric/harness imports independent of ONNX Runtime and
    # lets --print-live-procedure work on a host where model DLLs are blocked.
    from models.predictor import Predictor
    return Predictor()


def evaluate_roberta(df, predictor=None):
    print_header('EVALUATING ROBERTA ONNX MODEL')
    predictor = _load_predictor(predictor)
    if not predictor.roberta_healthy:
        raise RuntimeError('RoBERTa ONNX is unavailable; refusing a fake evaluation')

    texts = prepare_texts(df)
    probabilities = _require_branch(
        predictor._get_roberta_probs_batch(texts), len(texts), 'RoBERTa ONNX')
    predictions = [max(item, key=item.get) for item in probabilities]
    truths = [CATEGORY_NAMES[int(label)] for label in df['label']]
    return print_metrics(truths, predictions, 'ROBERTA ONNX (6-Class)')


def evaluate_ensemble(df, predictor=None):
    print_header('EVALUATING ENSEMBLE MODEL')
    predictor = _load_predictor(predictor)
    if predictor.ensemble_model is None:
        raise RuntimeError('Ensemble is unavailable; refusing a fake evaluation')

    texts = prepare_texts(df)
    probabilities = _require_branch(
        predictor._get_ensemble_probs_batch(texts), len(texts), 'Ensemble')
    predictions = [max(item, key=item.get) for item in probabilities]
    truths = [CATEGORY_NAMES[int(label)] for label in df['label']]
    return print_metrics(truths, predictions, 'ENSEMBLE (5-Classifiers Voting)')


def evaluate_orchestrator(df, predictor=None):
    print_header('EVALUATING ORCHESTRATOR (90% RoBERTa + 10% Ensemble)')
    predictor = _load_predictor(predictor)
    if not predictor.roberta_healthy or predictor.ensemble_model is None:
        raise RuntimeError('Orchestrator evaluation requires both healthy branches')

    started = time.time()
    output = predict_frame(df, predictor)
    truths = [CATEGORY_NAMES[label] for label in output['labels']]
    predictions = [item['category'] for item in output['results']]
    metrics = print_metrics(truths, predictions, 'ORCHESTRATOR (90:10 FUSION + GUARD)')
    elapsed = time.time() - started
    print(f'\n  Samples evaluated:  {len(df):,}')
    print(f'  Total time:         {elapsed:.4f}s')
    print(f'  Avg per sample:     {elapsed / len(df) * 1000:.2f} ms')
    print(f'  Throughput:        {len(df) / elapsed:.1f} emails/sec')
    return metrics


def main():
    parser = argparse.ArgumentParser(
        description='Evaluate the deployed ONNX and ensemble models on the blind test set')
    parser.add_argument('--model', choices=['roberta', 'ensemble', 'both'], default='both',
                        help='Which branch to evaluate (default: both)')
    parser.add_argument('--orchestrator', action='store_true',
                        help='Evaluate the fixed 90:10 fusion and post-fusion body guard')
    parser.add_argument('--test-set', type=Path, default=TEST_SET_PATH,
                        help='Holdout CSV (default: models/test_set.csv)')
    args = parser.parse_args()

    print('=' * 70)
    print('MODEL EVALUATION ON BLIND TEST SET (ONNX SERVING PATH)')
    print('=' * 70)
    if not args.test_set.exists():
        print(f'  ERROR: Test set not found at {args.test_set}')
        return 1

    try:
        # ONNX Runtime must initialise before pandas or sklearn in a plain
        # Windows process; otherwise the DirectML DLL can fail before model load.
        predictor = _load_predictor(None)
        import pandas as pd
        df = pd.read_csv(args.test_set)
        required = {'text', 'label', 'category', 'sender_email'}
        missing = required.difference(df.columns)
        if missing:
            print(f'  ERROR: Test set is missing columns: {sorted(missing)}')
            return 1
        df['label'] = df['label'].astype(int)
        print(f'\n  Test set: {len(df):,} samples')
        print(f'  Input cap: {MODEL_INPUT_MAX_WORDS} body words, sender domain prepended')
        print('\n  Class distribution:')
        for label, name in DISPLAY_NAMES.items():
            print(f'    {name}: {int((df["label"] == label).sum())}')

        if args.orchestrator:
            evaluate_orchestrator(df, predictor)
        else:
            results = {}
            if args.model in ('roberta', 'both'):
                results['roberta'] = evaluate_roberta(df, predictor)
            if args.model in ('ensemble', 'both'):
                results['ensemble'] = evaluate_ensemble(df, predictor)
            if len(results) == 2:
                print_header('MODEL COMPARISON')
                print(f'\n  {"Metric":<20} {"RoBERTa ONNX":<14} {"Ensemble":<12}')
                print('  ' + '-' * 48)
                for key, label in (
                    ('accuracy', 'Accuracy'), ('f1_macro', 'F1 (macro)'),
                    ('f1_weighted', 'F1 (weighted)'),
                ):
                    print(f'  {label:<20} {results["roberta"][key]:<14.4f} '
                          f'{results["ensemble"][key]:<12.4f}')
    except RuntimeError as exc:
        print(f'\n  ERROR: {exc}')
        return 1

    print('\n' + '=' * 70)
    print('EVALUATION COMPLETE')
    print('=' * 70)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
