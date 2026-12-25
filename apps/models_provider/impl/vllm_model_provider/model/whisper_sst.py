import os
import traceback
from typing import Dict

from openai import OpenAI

from common.utils.logger import maxkb_logger
from models_provider.base_model_provider import MaxKBBaseModel
from models_provider.impl.base_stt import BaseSpeechToText


class VllmWhisperSpeechToText(MaxKBBaseModel, BaseSpeechToText):
    api_key: str
    api_url: str
    model: str
    params: dict

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.api_key = kwargs.get("api_key")
        self.model = kwargs.get("model")
        self.params = kwargs.get("params")
        self.api_url = kwargs.get("api_url")

    @staticmethod
    def is_cache_model():
        return False

    @staticmethod
    def new_instance(model_type, model_name, model_credential: Dict[str, object], **model_kwargs):
        return VllmWhisperSpeechToText(
            model=model_name,
            api_key=model_credential.get("api_key"),
            api_url=model_credential.get("api_url"),
            params=model_kwargs,
            **model_kwargs,
        )

    def check_auth(self):
        cwd = os.path.dirname(os.path.abspath(__file__))
        with open(f"{cwd}/iat_mp3_16k.mp3", "rb") as audio_file:
            self.speech_to_text(audio_file)

    def speech_to_text(self, audio_file):
        base_url = self.api_url.rstrip("/")
        base_url = base_url if base_url.endswith("/v1") else f"{base_url}/v1"

        try:
            client = OpenAI(api_key=self.api_key, base_url=base_url)
            buf = audio_file.read()
            # 语言参数处理：不同后端接受的取值不同（OpenAI/vLLM 网关要求 ISO-639-1 如 "zh"，
            # 而部分 FunASR/Sherpa CPU 服务只认英文全称 "Chinese"）。支持模型参数配置 Language，
            # 若服务端返回 unsupported language 则自动切换格式或省略 language 重试，保证两种后端都能识别中文。
            filter_params = {k: v for k, v in self.params.items() if k not in {"model_id", "use_local", "streaming"}}
            raw_lang = filter_params.pop("Language", filter_params.pop("language", None)) or "zh"
            lang = str(raw_lang).strip()
            lang_alias_map = {"中文": "zh", "汉语": "zh", "chinese": "Chinese", "中文(简体)": "zh"}
            lang = lang_alias_map.get(lang.lower(), lang)

            def _try_transcribe(language):
                params = {"model": self.model, "file": buf}
                if language:
                    params["language"] = language
                return client.audio.transcriptions.create(**params, extra_body=filter_params)

            try:
                result = _try_transcribe(lang)
            except Exception as first_err:
                msg = str(first_err).lower()
                if "language" in msg and "400" in msg:
                    fallbacks = ["Chinese", "zh", None]
                    for cand in fallbacks:
                        if cand == lang or cand.lower() == lang.lower():
                            continue
                        try:
                            result = _try_transcribe(cand)
                            break
                        except Exception:
                            continue
                    else:
                        raise first_err
                else:
                    raise

            text = result.text or ""
            # 部分 Qwen3-ASR 网关指定 language 时会在结果前附带 "language Chinese<asr_text>" 元信息标签，提取正文部分
            import re as _re
            if "<asr_text>" in text:
                text = text.split("<asr_text>", 1)[1]
            text = _re.sub(r"</asr_text>", "", text).strip()
            return text

        except Exception as err:
            maxkb_logger.error(f":Error: {str(err)}: {traceback.format_exc()}")
            raise err
