import joblib
import numpy as np
import os
import re
import logging
from scipy.sparse import hstack

from models.utils.preprocessing import preprocess_text, extract_engineered_features
from models.roberta_model import get_roberta_model, MODEL_DIR
from utils.domain_intel import DOMAIN_BOOST_CAP
from utils.attachment_intel import ATTACHMENT_BOOST_CAP

logger = logging.getLogger(__name__)

# Anchored to the models package, NOT the working directory. These were all
# CWD-relative ('models/best_roberta_model.pth'), so launching the app from any
# other directory silently skipped every model -- see the note in
# roberta_model.py for the measured before/after.
ROBERTA_PATH = os.path.join(MODEL_DIR, 'best_roberta_model.pth')
ENSEMBLE_PATH = os.path.join(MODEL_DIR, 'ensemble_model.joblib')
VECTORIZER_PATH = os.path.join(MODEL_DIR, 'vectorizer.joblib')
ENCODER_PATH = os.path.join(MODEL_DIR, 'encoder.joblib')

CATEGORIES = ['spam', 'legitimate', 'promotion', 'malware', 'newsletter', 'phishing']

BASE_RISKS = {
    'legitimate': 5,
    'newsletter': 10,
    'promotion': 30,
    'spam': 50,
    'phishing': 80,
    'malware': 85
}

# The classifier input begins with 'sender:<domain> ' when the sender is known
# (see utils.gmail_client.prepare_for_model). The guard reads the address back
# out of that prefix rather than taking a separate argument, so what it checks
# cannot drift from what the model actually saw.
_SENDER_PREFIX_RE = re.compile(r'^sender:([^\s]+)\s*', re.I)


def sender_domain_from_prefix(text):
    """Return the sender domain the model was shown, or '' if there was none."""
    if not text:
        return ''
    m = _SENDER_PREFIX_RE.match(str(text).strip())
    return m.group(1).strip().lower() if m else ''


def strip_sender_prefix(text):
    """Return the message body without the sender prefix.

    The guard must match on the BODY. Leaving the domain in would mean a threat
    message from paypal.com matched on the word 'paypal' and the guard could not
    tell a spoof from a genuine internal message.
    """
    if not text:
        return ''
    return _SENDER_PREFIX_RE.sub('', str(text), count=1)


class Predictor:
    def __init__(self):
        self.roberta = None
        self.ensemble_model = None
        self.vectorizer = None
        self.encoder = None
        self._is_trained = False
        self.roberta_healthy = False
        self.categories = CATEGORIES
        self._load_models()

    def _load_models(self):
        # Load RoBERTa
        roberta_path = ROBERTA_PATH
        if os.path.exists(roberta_path):
            try:
                self.roberta = get_roberta_model()
                logger.info("RoBERTa model loaded successfully")
            except Exception as e:
                logger.warning(f"Failed to load RoBERTa: {e}")
                self.roberta = None
        else:
            logger.error("RoBERTa weights not found at %s", roberta_path)

        # Load Ensemble
        ensemble_path = ENSEMBLE_PATH
        vectorizer_path = VECTORIZER_PATH
        encoder_path = ENCODER_PATH

        if all(os.path.exists(p) for p in [ensemble_path, vectorizer_path, encoder_path]):
            try:
                self.ensemble_model = joblib.load(ensemble_path)
                self.vectorizer = joblib.load(vectorizer_path)
                self.encoder = joblib.load(encoder_path)
                logger.info("Ensemble model loaded successfully")
            except Exception as e:
                logger.warning(f"Failed to load ensemble: {e}")
                self.ensemble_model = None
                self.vectorizer = None
                self.encoder = None

        # "Predictor ready with: Ensemble" is not a healthy state and must not read
        # like a normal startup. RoBERTa is 90% of every prediction; without it the
        # blend collapses to the 10% ensemble, mean confidence falls from ~82% to
        # ~48%, and ordinary newsletters get called phishing. This exact silent
        # downgrade is what produced a scan where 7 job-alert emails were labelled
        # phishing at 33-42% confidence. Say so loudly, every time.
        self.roberta_healthy = (
            self.roberta is not None and getattr(self.roberta, 'is_loaded', False)
        )

        if self.roberta is not None or self.ensemble_model is not None:
            self._is_trained = True
            available = []
            if self.roberta_healthy:
                available.append('RoBERTa')
            if self.ensemble_model is not None:
                available.append('Ensemble')
            logger.info(f"Predictor ready with: {' + '.join(available)}")
        else:
            logger.warning("No trained models found. No predictions possible.")

        if not self.roberta_healthy:
            err = getattr(self.roberta, 'load_error', None) if self.roberta else \
                'model object was None'
            logger.error(
                "DEGRADED: RoBERTa is NOT loaded (%s). Predictions are coming "
                "from the ensemble ALONE -- 10%% of the intended model. Expect "
                "low confidences and wrong classes (newsletters -> phishing). "
                "Fix: launch from the project root, or check that "
                "models/best_roberta_model.pth and models/tokenizer_cache exist.",
                err)

    @property
    def is_trained(self):
        return self._is_trained

    def _get_roberta_probs(self, text):
        if self.roberta is None or not self.roberta.is_loaded:
            return None
        try:
            return self.roberta.predict_proba(text)
        except Exception as e:
            logger.warning(f"RoBERTa proba failed: {e}")
            return None

    def _get_ensemble_probs(self, text):
        if self.ensemble_model is None:
            return None
        try:
            processed = preprocess_text(text)
            if not processed:
                return None
            tfidf_vec = self.vectorizer.transform([processed])
            eng_features = extract_engineered_features([text])
            combined = hstack([tfidf_vec, eng_features])

            raw_probs = self.ensemble_model.predict_proba(combined)
            int_to_cat = {0: 'spam', 1: 'legitimate', 2: 'promotion',
                          3: 'malware', 4: 'newsletter', 5: 'phishing'}
            probs = {}
            for i, class_label in enumerate(self.encoder.classes_):
                cat_name = int_to_cat.get(int(class_label), str(class_label))
                probs[cat_name] = float(raw_probs[0][i])
            return probs
        except Exception as e:
            logger.warning(f"Ensemble proba failed: {e}")
            return None

    def _get_roberta_probs_batch(self, texts):
        if self.roberta is None or not self.roberta.is_loaded:
            return None
        try:
            return self.roberta.predict_proba_batch(texts)
        except Exception as e:
            logger.warning(f"RoBERTa batch proba failed: {e}")
            return None

    def _get_ensemble_probs_batch(self, texts):
        if self.ensemble_model is None:
            return None
        try:
            processed_texts = [preprocess_text(t) for t in texts]
            valid_indices = [i for i, t in enumerate(processed_texts) if t]
            if not valid_indices:
                uniform = {cat: 1.0/len(CATEGORIES) for cat in CATEGORIES}
                return [uniform for _ in texts]

            valid_texts = [processed_texts[i] for i in valid_indices]
            tfidf_vecs = self.vectorizer.transform(valid_texts)
            # BUG B FIX: engineered features must be extracted from RAW text, not the
            # preprocessed text. preprocess_text() replaces URLs with the token 'URL',
            # strips digits, and removes punctuation, so features 4 (has_url), 5
            # (has_phone), 7 (attach), 8 (cred), 9 (deadline) and 10 (prize) were
            # dead in the batch path. ensemble_train.py:103 and evaluate.py:195 both
            # pass raw text; this line was the only mismatch.
            eng_features = extract_engineered_features([texts[i] for i in valid_indices])
            combined = hstack([tfidf_vecs, eng_features])

            raw_probs = self.ensemble_model.predict_proba(combined)
            int_to_cat = {0: 'spam', 1: 'legitimate', 2: 'promotion',
                          3: 'malware', 4: 'newsletter', 5: 'phishing'}

            results = [None] * len(texts)
            for idx, result_idx in enumerate(valid_indices):
                probs = {}
                for i, class_label in enumerate(self.encoder.classes_):
                    cat_name = int_to_cat.get(int(class_label), str(class_label))
                    probs[cat_name] = float(raw_probs[idx][i])
                results[result_idx] = probs

            uniform = {cat: 1.0/len(CATEGORIES) for cat in CATEGORIES}
            for i in range(len(texts)):
                if results[i] is None:
                    results[i] = uniform

            return results
        except Exception as e:
            # This used to be logger.warning + return None, which is how a 20010
            # vs 20006 feature mismatch went unnoticed for an entire session: the
            # ensemble silently contributed nothing, the 0.90/0.10 blend in
            # predict_batch never ran, and every classification was pure RoBERTa
            # while the console showed one unremarkable warning line per batch.
            # A feature-shape failure is a broken artefact, not a soft condition,
            # so it is logged at ERROR with the shape that was actually passed.
            shape = None
            try:
                shape = combined.shape
            except Exception:
                pass
            logger.error(
                "Ensemble batch proba FAILED (%s: %s) shape=%s expected=%s. "
                "The ensemble contributed NOTHING to these predictions and the "
                "blend fell back to RoBERTa alone. Retrain with "
                "'python models/ensemble_train.py'.",
                type(e).__name__, e, shape,
                getattr(self.ensemble_model, 'n_features_in_', 'unknown'))
            return None

    @staticmethod
    def _clamp_signal_boosts(domain_boost=0, attachment_boost=0):
        """Bound each signal separately. Bad values are neutral, never fatal."""
        def _clean(value, cap):
            try:
                number = int(value or 0)
            except (TypeError, ValueError):
                return 0
            return min(max(number, 0), cap)

        domain = _clean(domain_boost, DOMAIN_BOOST_CAP)
        attachment = _clean(attachment_boost, ATTACHMENT_BOOST_CAP)
        return domain, attachment, domain + attachment

    def predict_batch(self, texts, domain_boosts=None, attachment_boosts=None):
        roberta_probs_list = self._get_roberta_probs_batch(texts)
        ensemble_probs_list = self._get_ensemble_probs_batch(texts)

        results = []
        for i in range(len(texts)):
            rp = roberta_probs_list[i] if roberta_probs_list else None
            ep = ensemble_probs_list[i] if ensemble_probs_list else None

            if rp is not None and ep is not None:
                final_probs = {}
                for cat in CATEGORIES:
                    final_probs[cat] = 0.90 * rp.get(cat, 0) + 0.10 * ep.get(cat, 0)
                source = 'roberta+ensemble'
            elif rp is not None:
                final_probs = rp
                source = 'roberta'
            elif ep is not None:
                final_probs = ep
                source = 'ensemble'
            else:
                final_probs = {cat: 1.0 / len(CATEGORIES) for cat in CATEGORIES}
                source = 'uniform'

            # A whole batch coming back 'ensemble' means the 90% model is gone.
            # Log it once per batch rather than per email, so the cause is visible
            # in the log even though the rows themselves look plausible.
            if source == 'ensemble' and not getattr(self, '_warned_degraded', False):
                self._warned_degraded = True
                logger.error(
                    "Predicting from the ENSEMBLE ALONE for this batch -- RoBERTa "
                    "is not contributing. Confidence and classes will both be "
                    "materially wrong.")

            category = max(final_probs, key=final_probs.get)
            confidence = final_probs[category]

            # Phase 5 guard. The model now sees the sender, which means a
            # spoofed From: header is a new way to get a threat verdict flipped
            # to 'legitimate'. Training-time spoof rows teach the rule; this
            # enforces it, and enforces it on the FUSED probability so neither
            # branch can veto it.
            category, guard = self._apply_body_overrides_domain(
                final_probs, category, texts[i])

            risk_score = self._calc_risk(final_probs, category)
            risk_level = self.get_risk_level(risk_score, category)
            is_spam = category != 'legitimate'

            domain_boost = domain_boosts[i] if domain_boosts and i < len(domain_boosts) else 0
            attachment_boost = (attachment_boosts[i] if attachment_boosts
                                and i < len(attachment_boosts) else 0)
            domain, attachment, signal_boost = self._clamp_signal_boosts(
                domain_boost, attachment_boost)

            item = {
                'category': category,
                'probabilities': final_probs,
                'risk_score': risk_score,
                'risk_level': risk_level,
                'is_spam': is_spam,
                'confidence': confidence * 100,
                'model_source': source,
                'guard_applied': guard
            }
            if signal_boost:
                item['domain_boost'] = domain
                item['attachment_boost'] = attachment
                item['signal_boost'] = signal_boost
            results.append(item)

        return results

    def predict_single(self, text, domain_boost=0, attachment_boost=0):
        roberta_probs = self._get_roberta_probs(text)
        ensemble_probs = self._get_ensemble_probs(text)

        if roberta_probs is not None and ensemble_probs is not None:
            final_probs = {}
            for cat in CATEGORIES:
                final_probs[cat] = 0.90 * roberta_probs.get(cat, 0) + 0.10 * ensemble_probs.get(cat, 0)
            source = 'roberta+ensemble'
        elif roberta_probs is not None:
            final_probs = roberta_probs
            source = 'roberta'
        elif ensemble_probs is not None:
            final_probs = ensemble_probs
            source = 'ensemble'
        else:
            final_probs = {cat: 1.0 / len(CATEGORIES) for cat in CATEGORIES}
            source = 'uniform'

        category = max(final_probs, key=final_probs.get)
        confidence = final_probs[category]

        # Same guard as the batch path -- see _apply_body_overrides_domain.
        category, guard = self._apply_body_overrides_domain(
            final_probs, category, text)

        risk_score = self._calc_risk(final_probs, category)
        risk_level = self.get_risk_level(risk_score, category)
        is_spam = category != 'legitimate'
        domain, attachment, signal_boost = self._clamp_signal_boosts(
            domain_boost, attachment_boost)

        result = {
            'category': category,
            'probabilities': final_probs,
            'risk_score': risk_score,
            'risk_level': risk_level,
            'is_spam': is_spam,
            'confidence': confidence * 100,
            'model_source': source,
            'guard_applied': guard
        }
        if signal_boost:
            result['domain_boost'] = domain
            result['attachment_boost'] = attachment
            result['signal_boost'] = signal_boost
        return result

    # ------------------------------------------------------------------
    # Phase 5 serve-time guard
    # ------------------------------------------------------------------
    # Invariant: the BODY always overrides the DOMAIN. A trusted sender can make
    # a message look safer to the model, so a spoofed From: header becomes an
    # obvious bypass unless something is checking the body independently. This
    # reads the domain back out of the 'sender:' prefix the model itself saw, so
    # it cannot disagree with what was classified.
    #
    # Deliberately narrow. It only ever ESCALATES a safe verdict toward a threat
    # class, never the reverse, so it cannot invent a false negative and it
    # cannot downgrade a message the model already called hostile.
    THREAT_MARKERS = (
        ('credential', (
            r'verify your (?:account|password|identity|card)',
            r'confirm your (?:card|password|identity|card|account)',
            r'update your (?:billing|account|card|password) details',
            r'log ?in to (?:secure|verify|your account)',
            r'enter your (?:card number|password|account number)',
            r'sign in with your (?:email|password)',
            r'password will expire',
            r'validate your card',
        )),
        ('payment_redirect', (
            r'wire transfer',
            r'bank account details',
            r'customs (?:handling|desk|charge|fee)',
            r'processing fee of',
            r'send the payment to',
            r'pay the (?:clearance|processing|handling) (?:fee|amount|charge)',
        )),
        ('account_threat', (
            r'account will be (?:suspended|closed|locked|frozen|deleted)',
            r'within (?:12|24|48) hours',
            r'account will be permanently (?:deleted|closed)',
            r'immediate action is required to avoid',
            r'will be closed unless you',
        )),
        ('malware_lure', (
            r'\.docm\b', r'\.exe\b', r'\.scr\b', r'\.msi\b',
            r'enable (?:content|macros)', r'disable protected view',
            r'allow macros', r'run the (?:installer|setup)',
        )),
    )

    def _apply_body_overrides_domain(self, final_probs, category, text):
        """Return (category, guard_info). guard_info is None unless it fired."""
        if category not in ('legitimate', 'promotion', 'newsletter'):
            return category, None

        body = strip_sender_prefix(text)
        low = (body or '').lower()

        hits = []
        for name, patterns in self.THREAT_MARKERS:
            for pat in patterns:
                if re.search(pat, low):
                    hits.append(name)
                    break

        if not hits:
            return category, None

        # malware lure outranks the others: a request to enable macros is a
        # stronger signal than the urgency wording that usually accompanies it.
        escalated = 'malware' if 'malware_lure' in hits else 'phishing'
        domain = sender_domain_from_prefix(text)
        guard = {
            'markers': hits,
            'from': category,
            'to': escalated,
            'sender_domain': domain,
        }
        logger.warning(
            "GUARD: %s body from %s was classified '%s' and was escalated to "
            "'%s' on markers %s", escalated, domain or 'an unknown sender',
            category, escalated, hits)
        return escalated, guard

    def _calc_risk(self, probs, category):
        confidence = max(probs.values()) if probs else 0.5
        base_risk = BASE_RISKS.get(category, 40)
        risk_score = base_risk * confidence
        if confidence < 0.25:
            risk_score *= 0.5
        return min(max(int(risk_score), 0), 100)

    def get_risk_level(self, risk_score, category=None):
        # 70, not 61: this must agree with calculate_urgency_level() in
        # utils/helpers.py so risk and urgency use one scale everywhere.
        if risk_score >= 70:
            return 'High'
        elif risk_score >= 41:
            return 'Medium'
        return 'Low'

    def get_category_info(self, category):
        info = {
            'legitimate': {'color': 'success', 'icon': 'check-circle', 'emoji': '✅',
                           'description': 'Safe and legitimate email content',
                           'display_name': 'Not Spam', 'risk_level': 'Very Low'},
            'promotion': {'color': 'info', 'icon': 'bullhorn', 'emoji': '📢',
                          'description': 'Marketing or promotional content',
                          'display_name': 'Promotion', 'risk_level': 'Low'},
            'phishing': {'color': 'dark', 'icon': 'skull-crossbones', 'emoji': '🎣',
                         'description': 'Phishing attempt - credential theft',
                         'display_name': 'Phishing', 'risk_level': 'High'},
            'malware': {'color': 'warning', 'icon': 'virus', 'emoji': '🦠',
                        'description': 'Malware or malicious software',
                        'display_name': 'Malware', 'risk_level': 'High'},
            'newsletter': {'color': 'secondary', 'icon': 'newspaper', 'emoji': '📰',
                           'description': 'Newsletter or subscription content',
                           'display_name': 'Newsletter', 'risk_level': 'Low'},
            'spam': {'color': 'danger', 'icon': 'exclamation-triangle', 'emoji': '🚨',
                     'description': 'General spam content',
                     'display_name': 'Spam', 'risk_level': 'High'}
        }
        return info.get(category, info['legitimate'])

    def get_risk_color_info(self, risk_level):
        legacy_map = {'Very Low': 'Low', 'Critical': 'High'}
        normalized = legacy_map.get(risk_level, risk_level)
        colors = {
            'Low': {'color': 'success', 'icon': 'check-circle', 'emoji': '🟢'},
            'Medium': {'color': 'warning', 'icon': 'exclamation-circle', 'emoji': '⚠️'},
            'High': {'color': 'danger', 'icon': 'exclamation-triangle', 'emoji': '🔴'}
        }
        return colors.get(normalized, colors['Low'])
