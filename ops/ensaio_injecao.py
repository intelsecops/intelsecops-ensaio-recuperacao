"""SOMENTE REPOSITÓRIO DE ENSAIO (branch ensaio-injecao). Nunca entra no candidato de produção.

Envolve a verificação NORMAL pós-deploy (job verify) e injeta uma falha sintética conforme a variável do repositório
ENSAIO_INJECAO. Não altera verify_deploy.py: substitui apenas a função de leitura em memória, neste processo.
  (vazio)      → delega sem alteração (equivale a `python ops/verify_deploy.py …`)
  falha        → status.json responde HTTP 403 sintético (não recuperável): a verificação normal falha na hora
  transitorio  → a 1ª leitura de app.js responde HTTP 503 sintético; as seguintes são reais (deve verificar OK)
Recusa a verificação da recuperação (--recovery) e qualquer outro modo.
"""
import os
import sys
import urllib.error
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_deploy as VD  # noqa: E402

MODOS = ("", "falha", "transitorio")


def instalar(modo):
    real, feitos = VD.fetch, {"transitorio": 0}

    def fetch(url, opener=None, timeout=VD.TIMEOUT_REQ_S):
        caminho = urlsplit(url).path
        if modo == "falha" and caminho.endswith("/status.json"):
            raise urllib.error.HTTPError(url, 403, "injecao sintetica de ensaio", {}, None)
        if modo == "transitorio" and caminho.endswith("/app.js") and feitos["transitorio"] == 0:
            feitos["transitorio"] += 1
            raise urllib.error.HTTPError(url, 503, "injecao sintetica de ensaio", {}, None)
        return real(url, opener, timeout)

    VD.fetch = fetch


def main():
    modo = os.environ.get("ENSAIO_INJECAO", "").strip()
    if "--recovery" in sys.argv:
        sys.exit("injeção de ensaio proibida na verificação da recuperação")
    if modo not in MODOS:
        sys.exit(f"modo de injeção desconhecido: {modo!r}")
    if modo:
        print(f"::warning title=ENSAIO::injeção sintética ativa na verificação normal: modo={modo}")
        instalar(modo)
    VD.main()


if __name__ == "__main__":
    main()
