#!/usr/bin/env python3
"""verificação pós-deploy (somente leitura).

Uso:
  python3 ops/verify_deploy.py --url https://<site>/ --expected-generation <id> --package build/site \
      [--state state] [--attempts 10] [--wait 30]

Busca no site publicado o status.json e o manifest.json (com parâmetro anti-cache) e confere:
- a geração publicada é a esperada (tolera atraso de CDN: tenta de novo até --attempts vezes);
- todo arquivo do manifesto publicado existe e tem o SHA-256 do pacote local;
- o data.json publicado bate com a referência de integridade do status.json.
Com --state, registra a publicação VERIFICADA em published.json (fonte do campo
last_verified_publication da próxima geração; sem dependência circular).
Sai com 0 se verificado, 1 se divergente, 2 se não foi possível verificar.
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gha import annotate  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


TIMEOUT_REQ_S = 20


def fetch(url, opener=None, timeout=TIMEOUT_REQ_S):
    op = opener or (lambda req, t: urllib.request.urlopen(req, timeout=t))  # noqa: S310
    req = urllib.request.Request(url, headers={"User-Agent": "INTELSECOPS-VerifyDeploy/1.0", "Cache-Control": "no-cache"})
    with op(req, timeout) as r:
        return r.read()


# Falhas TRANSITÓRIAS de transporte e respostas HTTP recuperáveis (em status, manifesto e cada arquivo) são
# repetidas dentro de um PRAZO GLOBAL efetivo: antes de cada requisição, tentativa e espera verifica-se o tempo
# restante, e o timeout de cada requisição é limitado a esse orçamento. Erro não recuperável e divergência de
# conteúdo (SHA-256), de manifesto ou de integridade são fatais. Geração ainda não propagada é tolerada (CDN).
# Cada evento registra arquivo (caminho relativo, sem parâmetros), tentativa, código HTTP e duração.
HTTP_RECUPERAVEIS = {404, 408, 425, 429, 500, 502, 503, 504}
TENTATIVAS_ARQUIVO = 3
ESPERAS_ARQUIVO = (5, 15)          # segundos entre tentativas do mesmo arquivo
PRAZO_TOTAL_S = 600                # limite da verificação inteira (o job tem timeout de 15 min)
MIN_REQ_S = 1                      # orçamento mínimo para iniciar uma requisição


class PrazoEsgotado(Exception):
    pass


def _classificar(e):
    """(recuperável, código HTTP ou None, nome do erro)."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code in HTTP_RECUPERAVEIS, e.code, "HTTPError"
    if isinstance(e, (urllib.error.URLError, TimeoutError, ConnectionError, OSError)):
        return True, None, type(e).__name__
    return False, None, type(e).__name__


class _Prazo:
    def __init__(self, relogio, total):
        self.relogio, self.limite = relogio, relogio() + total

    def restante(self):
        return self.limite - self.relogio()

    def timeout(self):
        r = self.restante()
        if r < MIN_REQ_S:
            raise PrazoEsgotado()
        return min(TIMEOUT_REQ_S, r)

    def esperar(self, s, sleep):
        if self.restante() - s < MIN_REQ_S:     # a espera não pode consumir o orçamento da próxima requisição
            raise PrazoEsgotado()
        sleep(s)


def _ler(url, rel, opener, prazo, sleep, eventos, relogio):
    """Lê com repetição limitada para falhas recuperáveis, dentro do prazo global."""
    for n in range(1, TENTATIVAS_ARQUIVO + 1):
        t = prazo.timeout()
        t0 = relogio()
        try:
            return fetch(url, opener, timeout=t)
        except (urllib.error.URLError, OSError) as e:
            rec, code, nome = _classificar(e)
            eventos.append({"arquivo": rel, "tentativa": n, "http": code, "erro": nome,
                            "duracao_ms": int((relogio() - t0) * 1000), "recuperavel": rec})
            if not rec or n == TENTATIVAS_ARQUIVO:
                raise
            prazo.esperar(ESPERAS_ARQUIVO[min(n - 1, len(ESPERAS_ARQUIVO) - 1)], sleep)


def verify(base, expected, package, opener=None, attempts=10, wait=30, sleep=time.sleep, relogio=time.monotonic):
    base = base if base.endswith("/") else base + "/"
    local = json.load(open(os.path.join(package, "manifest.json"), encoding="utf-8"))
    last, eventos = None, []
    prazo = _Prazo(relogio, PRAZO_TOTAL_S)

    def fim(r):
        if eventos:
            r = dict(r, eventos_transitorios=eventos[:50])
        return r

    try:
        for i in range(attempts):
            bust = f"?v={expected}-{i}"
            try:
                st = json.loads(_ler(base + "status.json" + bust, "status.json", opener, prazo, sleep, eventos, relogio))
                man = json.loads(_ler(base + "manifest.json" + bust, "manifest.json", opener, prazo, sleep, eventos, relogio))
            except ValueError:
                last = {"ok": False, "code": 2, "reason": "status/manifesto ilegível (JSON inválido)"}
            except (urllib.error.URLError, OSError) as e:
                rec, code, nome = _classificar(e)
                last = {"ok": False, "code": 2, "reason": f"não foi possível ler status/manifesto: {nome}"
                        + (f" (HTTP {code})" if code else "")}
                if not rec:
                    return fim(last)                     # não recuperável: fatal, sem nova rodada
            else:
                if st.get("generation_id") != expected or man.get("generation_id") != expected:
                    last = {"ok": False, "code": 1, "reason": f"geração publicada {st.get('generation_id')} ≠ esperada {expected} "
                                                              f"(pode ser atraso de CDN)"}
                else:
                    probs = []
                    if man.get("files") != local.get("files"):
                        probs.append("manifesto publicado difere do pacote local")
                    for rel, meta in (local.get("files") or {}).items():
                        try:
                            body = _ler(base + rel + bust, rel, opener, prazo, sleep, eventos, relogio)
                        except (urllib.error.URLError, OSError) as e:
                            rec, code, nome = _classificar(e)
                            probs.append(f"{rel}: indisponível ({nome}{f' {code}' if code else ''})")
                            continue
                        if hashlib.sha256(body).hexdigest() != meta["sha256"]:
                            probs.append(f"{rel}: SHA-256 publicado diverge")     # conteúdo: fatal, sem repetição
                    if not probs:
                        return fim({"ok": True, "code": 0, "generation_id": expected, "attempt": i + 1,
                                    "files": len(local["files"])})
                    return fim({"ok": False, "code": 1, "reason": "; ".join(probs[:5])})
            if i < attempts - 1:
                prazo.esperar(wait, sleep)
    except PrazoEsgotado:
        last = dict(last or {"ok": False, "code": 1, "reason": "prazo global esgotado antes da conclusão"}, prazo_esgotado=True)
    return fim(last)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--expected-generation", required=True)
    ap.add_argument("--package", required=True)
    ap.add_argument("--state")
    ap.add_argument("--attempts", type=int, default=10)
    ap.add_argument("--wait", type=int, default=30)
    ap.add_argument("--recovery", action="store_true",
                    help="verificação independente da publicação RECUPERADA (após recover-deploy)")
    a = ap.parse_args()
    res = verify(a.url, a.expected_generation, a.package, attempts=a.attempts, wait=a.wait)
    record(res, a.expected_generation, a.url, a.state, a.recovery)
    print(json.dumps(res, ensure_ascii=False))
    if not res["ok"] and a.recovery:
        annotate("error", "ALERTA CRÍTICO", f"a recuperação também falhou ({res.get('reason')}). "
                 "O site pode estar servindo uma geração não verificada. Intervenção humana necessária; "
                 "nenhuma nova recuperação automática será disparada por esta execução.")
    sys.exit(res["code"])


def record(res, expected, url, state, recovery=False):
    """O estado de publicação só muda depois de verificação bem-sucedida. Recuperação sempre auditada."""
    if not state:
        return
    sys.path.insert(0, ROOT)
    from pipeline.state import StateStore
    st = StateStore(state)
    if res["ok"]:
        if recovery:
            st.audit("recovery_verified", generation_id=expected, files=res.get("files"))
        st.mark_published(expected, url)
    elif recovery:
        st.audit("recovery_verification_failed", generation_id=expected, reason=str(res.get("reason"))[:300],
                 severity="critical")
    else:
        st.audit("publication_verification_failed", generation_id=expected, reason=str(res.get("reason"))[:300])


if __name__ == "__main__":
    main()
