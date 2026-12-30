#!/usr/bin/env python3
"""Barreiras da recuperação automática (sem rede, salvo a leitura do status público em `publico`).

artefato (C2/integridade): antes de qualquer republicação, o pacote reconstruído precisa ser EXATAMENTE a última
  publicação verificada: generation_id do manifesto e do status = published.json; manifesto íntegro (SHA-256 de cada
  arquivo); data.json idêntico ao `public` do snapshot (proveniência pelo public_sha256 do estado); política pública
  vigente; barreira de privacidade (verify_public) aprovada.
publico (C2): imediatamente antes do deploy de recuperação, relê o status público. Só republica se o site ainda
  serve a geração que falhou na verificação desta execução. Site já na geração-alvo ⇒ nada a fazer. Outra geração,
  publicação verificada mais recente ou status indisponível ⇒ aborta (conservador).

artefato-tar (integridade no deploy): o tar armazenado que o deploy vai publicar tem o MESMO SHA-256 registrado na
  validação; extraído com segurança, passa de novo por todas as barreiras de `artefato`.
Estado obrigatório: published.json ausente, ilegível, incompatível ou inconsistente com a geração-alvo impede a
  republicação.

Saída: uma linha JSON e código: 0 = prosseguir · 3 = nada a fazer (site já na geração-alvo) · ≥10 = abortar.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.path.insert(0, os.path.join(ROOT, "collector"))

GEN = re.compile(r"^\d{8}T\d{6}Z-[A-Za-z0-9]{1,20}(?:-[A-Za-z0-9]{1,20}){0,2}$")   # = pipeline.state.GEN_RE
OK, NADA, ABORTA_ARTEFATO, ABORTA_PUBLICO, ABORTA_INDISPONIVEL, ABORTA_MAIS_RECENTE, ABORTA_ESTADO = 0, 3, 10, 20, 21, 22, 23


def _instante(gen):
    return gen[:16] if isinstance(gen, str) and GEN.match(gen) else None


def checar_artefato(pacote, estado):
    """(código, motivo). Toda falha é terminal para a recuperação."""
    from pipeline.package import verify_manifest
    from pipeline.state import sha256_json
    import public_policy as pp
    import verify_public as vp
    try:
        pub = json.load(open(os.path.join(estado, "published.json"), encoding="utf-8"))
        alvo = pub["generation_id"]
    except (OSError, ValueError, KeyError, TypeError):
        return ABORTA_ARTEFATO, "published.json ausente ou inválido: sem geração verificada de referência"
    if not GEN.match(str(alvo)):
        return ABORTA_ARTEFATO, "published.json com identificador de geração inválido"
    try:
        man = json.load(open(os.path.join(pacote, "manifest.json"), encoding="utf-8"))
        st = json.load(open(os.path.join(pacote, "status.json"), encoding="utf-8"))
        data = json.load(open(os.path.join(pacote, "data.json"), encoding="utf-8"))
    except (OSError, ValueError):
        return ABORTA_ARTEFATO, "artefato ausente ou corrompido (manifest/status/data ilegível)"
    if man.get("generation_id") != alvo or st.get("generation_id") != alvo:
        return ABORTA_ARTEFATO, "artefato de geração diferente da última publicação verificada"
    probs = verify_manifest(pacote)
    if probs:
        return ABORTA_ARTEFATO, "manifesto do artefato não confere (integridade)"
    try:
        snap = json.load(open(os.path.join(estado, "snapshots", f"{alvo}.json"), encoding="utf-8"))
    except (OSError, ValueError):
        return ABORTA_ARTEFATO, "snapshot da última publicação verificada ausente ou ilegível (proveniência)"
    if snap.get("generation_id") != alvo or snap.get("public_sha256") != sha256_json(snap.get("public") or {}):
        return ABORTA_ARTEFATO, "snapshot inconsistente (proveniência)"
    if sha256_json(data) != snap.get("public_sha256"):
        return ABORTA_ARTEFATO, "data.json do artefato difere do snapshot verificado (proveniência)"
    if (data.get("public_policy") or {}).get("version") != pp.POLICY_VERSION or data.get("schema_version") != pp.SCHEMA_VERSION:
        return ABORTA_ARTEFATO, "artefato incompatível com a política/esquema vigentes"
    cfg = json.load(open(os.path.join(ROOT, "collector", "config.json"), encoding="utf-8"))
    _, prob = vp.check_package(pacote, cfg, [], require=vp.STATIC_REQUIRED + vp.GENERATED_REQUIRED + ["manifest.json"])
    if prob:
        return ABORTA_ARTEFATO, "artefato reprovado na barreira de publicação/privacidade"
    return OK, f"artefato íntegro da última publicação verificada ({alvo})"


def _extrair_seguro(tar_path, destino):
    import tarfile
    with tarfile.open(tar_path, "r:*") as tf:
        membros = tf.getmembers()
        for m in membros:
            nome = m.name
            if (nome.startswith(("/", "\\")) or ".." in nome.replace("\\", "/").split("/")
                    or not (m.isfile() or m.isdir())):
                raise ValueError("membro inseguro no artefato")
        tf.extractall(destino, members=membros, filter="data")


def checar_tar(tar_path, sha_esperado, destino, estado):
    """O artefato que vai ao deploy é o MESMO validado: SHA-256 do tar armazenado = registrado na validação; o
    conteúdo extraído passa de novo por todas as barreiras do `artefato`."""
    if not (isinstance(sha_esperado, str) and re.fullmatch(r"[0-9a-f]{64}", sha_esperado)):
        return ABORTA_ARTEFATO, "identidade do artefato validado ausente ou inválida"
    try:
        h = hashlib.sha256(open(tar_path, "rb").read()).hexdigest()
    except OSError:
        return ABORTA_ARTEFATO, "artefato armazenado ausente"
    if h != sha_esperado:
        return ABORTA_ARTEFATO, "artefato armazenado difere do validado (substituição ou corrupção)"
    try:
        os.makedirs(destino, exist_ok=True)
        _extrair_seguro(tar_path, destino)
    except (OSError, ValueError, EOFError) as e:
        return ABORTA_ARTEFATO, f"artefato armazenado ilegível ou inseguro ({type(e).__name__})"
    code, msg = checar_artefato(destino, estado)
    return code, ("artefato armazenado idêntico ao validado; " + msg) if code == OK else msg


def ler_status(url, opener=None, tentativas=3, espera=5, sleep=time.sleep):
    op = opener or (lambda req, t: urllib.request.urlopen(req, timeout=t))  # noqa: S310
    base = url if url.endswith("/") else url + "/"
    for n in range(tentativas):
        try:
            req = urllib.request.Request(base + f"status.json?guarda={int(time.time())}-{n}",
                                         headers={"User-Agent": "INTELSECOPS-RecoveryGuard/1.0", "Cache-Control": "no-cache"})
            with op(req, 20) as r:
                return json.loads(r.read())
        except (urllib.error.URLError, OSError, ValueError):
            if n < tentativas - 1:
                sleep(espera)
    return None


def ler_publicado(estado):
    """generation_id do published.json do estado operacional, ou None se ausente, ilegível, incompatível ou inválido."""
    try:
        pub = json.load(open(os.path.join(estado, "published.json"), encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    gen = pub.get("generation_id") if isinstance(pub, dict) else None
    return gen if isinstance(gen, str) and GEN.match(gen) else None


def decidir_publico(status, gen_falhou, gen_alvo, publicado_estado):
    """(código, motivo) a partir do status público lido agora e do published.json do estado (OBRIGATÓRIO)."""
    if not (GEN.match(str(gen_falhou)) and GEN.match(str(gen_alvo))):
        return ABORTA_PUBLICO, "gerações de referência inválidas"
    if not (isinstance(publicado_estado, str) and GEN.match(publicado_estado)):
        return ABORTA_ESTADO, "estado da última publicação verificada ausente, ilegível ou inválido: republicação impedida"
    if _instante(publicado_estado) > _instante(gen_alvo):
        return ABORTA_MAIS_RECENTE, "há publicação verificada mais recente que a geração-alvo no estado"
    if publicado_estado != gen_alvo:
        return ABORTA_ESTADO, "estado inconsistente: a geração-alvo não é a última publicação verificada registrada"
    if not isinstance(status, dict):
        return ABORTA_INDISPONIVEL, "status público indisponível: recuperação abortada (conservador)"
    viva = status.get("generation_id")
    lvp = (status.get("last_verified_publication") or {}).get("generation_id")
    if lvp and _instante(lvp) and _instante(lvp) > _instante(gen_alvo):
        return ABORTA_MAIS_RECENTE, "o site declara publicação verificada mais recente que a geração-alvo"
    if viva == gen_alvo:
        return NADA, "o site já serve a geração-alvo: nada a republicar"
    if viva != gen_falhou:
        return ABORTA_PUBLICO, "o site serve geração diferente da que falhou nesta execução: recuperação abortada"
    return OK, "o site ainda serve a geração que falhou na verificação: republicação autorizada"


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    a1 = sub.add_parser("artefato"); a1.add_argument("--package", required=True); a1.add_argument("--state", required=True)
    a2 = sub.add_parser("publico"); a2.add_argument("--url", required=True); a2.add_argument("--falhou", required=True)
    a2.add_argument("--alvo", required=True); a2.add_argument("--state", required=True)
    a3 = sub.add_parser("artefato-tar"); a3.add_argument("--tar", required=True); a3.add_argument("--sha", required=True)
    a3.add_argument("--dir", required=True); a3.add_argument("--state", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "artefato":
        code, msg = checar_artefato(a.package, a.state)
    elif a.cmd == "artefato-tar":
        code, msg = checar_tar(a.tar, a.sha, a.dir, a.state)
    else:
        code, msg = decidir_publico(ler_status(a.url), a.falhou, a.alvo, ler_publicado(a.state))
    print(json.dumps({"guarda": a.cmd, "codigo": code, "motivo": msg}, ensure_ascii=False))
    out = os.environ.get("GITHUB_OUTPUT")
    if out and a.cmd == "publico":
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"acao={'republicar' if code == OK else 'nada' if code == NADA else 'abortar'}\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
