"""Resiliência da publicação e recuperação automática — regressão permanente.

Cobre: cadeia de jobs (avaliador local das condições do GitHub Actions, validado contra a execução real de
29/12 12:16 BRT), cancelamentos, concorrência/regressão de publicação, falha parcial, erro transitório recuperável,
falha da verificação da recuperação, prevenção de ciclos e integridade do artefato (ausente, corrompido,
incompatível, geração errada).
"""
import json
import hashlib
import os
import shutil
import sys
import tempfile
import unittest
import urllib.error
from datetime import timedelta

os.environ["INTELSECOPS_SIMULACAO"] = "1"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, os.path.join(ROOT, "ops"))
sys.path.insert(0, os.path.join(ROOT, "collector"))
sys.path.insert(0, ROOT)

import gha_eval as G  # noqa: E402
from pipeline_fakes import NOW, FakeNet  # noqa: E402

import public_policy as pp  # noqa: E402
import recovery_alert as RA  # noqa: E402
import recovery_guard as RG  # noqa: E402
import verify_deploy as VD  # noqa: E402
from pipeline import run as R  # noqa: E402
from pipeline.fetch import Fetcher  # noqa: E402
from pipeline.state import StateStore  # noqa: E402

WF = os.path.join(ROOT, ".github", "workflows", "pipeline.yml")
OUT = {"gate": {"enabled": "true", "fresh": "false"}, "build": {"skipped": "false", "generation": "g-falhou"}}
CADEIA = ("recover-build", "recover-deploy", "verify-recovery")
ALTERAM = ("deploy", "recover-deploy")          # jobs que alteram o ambiente (publicam)


def rodar(resultados, cancelar_antes_de=(), cancelar_durante=()):
    return G.simular(G.carregar(WF), resultados, outputs=OUT, cancelar_antes_de=cancelar_antes_de,
                     cancelar_durante=cancelar_durante)


# ─────────────────────────── avaliador × comportamento real do GitHub Actions ───────────────────────────
class AvaliadorReproduzExecucaoReal(unittest.TestCase):
    """Execução 52550275163 (29/12 12:16 BRT), workflow anterior: recover-build success, recover-deploy e
    verify-recovery skipped, recovery-alert executado. O avaliador precisa reproduzir isso."""

    WF_ANTERIOR = """
jobs:
  gate: {}
  build: {needs: gate, if: "needs.gate.outputs.enabled == 'true' && needs.gate.outputs.fresh != 'true'"}
  deploy: {needs: build, if: "needs.build.outputs.skipped != 'true'"}
  verify: {needs: [build, deploy]}
  recover-build: {needs: [build, deploy, verify], if: "failure() && needs.deploy.result == 'success' && needs.verify.result == 'failure'"}
  recover-deploy: {needs: recover-build}
  verify-recovery: {needs: [recover-build, recover-deploy]}
  recovery-alert: {needs: [verify, recover-build, recover-deploy, verify-recovery], if: "always() && needs.verify.result == 'failure'"}
"""

    def test_reproduz_o_defeito(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "wf.yml"); open(p, "w").write(self.WF_ANTERIOR)
        r = G.simular(G.carregar(p), {"verify": "failure", "recovery-alert": "failure"}, outputs=OUT)
        self.assertEqual(r, {"gate": "success", "build": "success", "deploy": "success", "verify": "failure",
                             "recover-build": "success", "recover-deploy": "skipped", "verify-recovery": "skipped",
                             "recovery-alert": "failure"})


# ─────────────────────────── cenários de cadeia (workflow corrigido) ───────────────────────────
class Cadeia(unittest.TestCase):
    def test_c1_verify_falha_cadeia_completa(self):
        r = rodar({"verify": "failure"})
        self.assertEqual([r[j] for j in CADEIA], ["success"] * 3)
        self.assertEqual(r["recovery-alert"], "success")

    def test_c2_condicoes_explicitas(self):
        jobs = G.carregar(WF)
        for j in CADEIA:
            self.assertIn("!cancelled()", jobs[j]["if"], j)
            self.assertNotIn("always()", jobs[j]["if"], j)
        self.assertIn("needs.recover-build.result == 'success'", jobs["recover-deploy"]["if"])
        self.assertIn("needs.recover-deploy.result == 'success'", jobs["verify-recovery"]["if"])

    def test_verify_ok_sem_recuperacao(self):
        r = rodar({})
        self.assertEqual([r[j] for j in CADEIA + ("recovery-alert",)], ["skipped"] * 4)

    def test_deploy_falha_sem_recuperacao_e_sem_alerta_de_recuperacao(self):
        r = rodar({"deploy": "failure"})
        self.assertEqual([r[j] for j in CADEIA], ["skipped"] * 3)

    def test_falha_parcial_reconstrucao(self):
        r = rodar({"verify": "failure", "recover-build": "failure"})
        self.assertEqual((r["recover-deploy"], r["verify-recovery"]), ("skipped", "skipped"))
        self.assertTrue(RA.decide("failure", "failure", "skipped", "skipped", "")[0])

    def test_falha_parcial_republicacao(self):
        r = rodar({"verify": "failure", "recover-deploy": "failure"})
        self.assertEqual(r["verify-recovery"], "skipped")
        self.assertTrue(RA.decide("failure", "success", "failure", "skipped", "0")[0])

    def test_falha_da_verificacao_da_recuperacao_sem_nova_recuperacao(self):
        r = rodar({"verify": "failure", "verify-recovery": "failure"})
        self.assertEqual(r["recovery-alert"], "success")
        crit, msg = RA.decide("failure", "success", "success", "failure", "0")
        self.assertTrue(crit)
        # nenhum job reage à falha de verify-recovery além do alerta (sem ciclo)
        dependentes = [j for j, d in G.carregar(WF).items() if "verify-recovery" in d["needs"]]
        self.assertEqual(dependentes, ["recovery-alert"])


class Cancelamentos(unittest.TestCase):
    """Nenhuma publicação ou republicação após cancelamento; o cancelamento após deploy fica observável."""

    def _sem_publicacao_apos(self, r, ponto):
        ordem = list(G.carregar(WF))
        depois = ordem[ordem.index(ponto):]
        for j in ALTERAM:
            if j in depois:
                self.assertIn(r[j], ("skipped", "cancelled"), (ponto, j, r))

    def test_cancelado_antes_do_build(self):
        r = rodar({}, cancelar_antes_de=("build",))
        self._sem_publicacao_apos(r, "build")
        self.assertEqual(r["recovery-alert"], "skipped")          # nada foi publicado

    def test_cancelado_antes_do_deploy(self):
        r = rodar({}, cancelar_antes_de=("deploy",))
        self._sem_publicacao_apos(r, "deploy")

    def test_cancelado_durante_verify(self):
        r = rodar({}, cancelar_durante=("verify",))
        self.assertEqual(r["verify"], "cancelled")
        self.assertEqual([r[j] for j in CADEIA], ["skipped"] * 3)
        self.assertEqual(r["recovery-alert"], "success")          # observável
        self.assertIn("cancelada", RA.decide("cancelled", "skipped", "skipped", "skipped", "")[1])

    def test_cancelado_antes_da_republicacao(self):
        r = rodar({"verify": "failure"}, cancelar_antes_de=("recover-deploy",))
        self.assertEqual(r["recover-build"], "success")
        self.assertEqual((r["recover-deploy"], r["verify-recovery"]), ("skipped", "skipped"))
        self.assertEqual(r["recovery-alert"], "success")

    def test_cancelado_durante_a_republicacao(self):
        r = rodar({"verify": "failure"}, cancelar_durante=("recover-deploy",))
        self.assertEqual((r["recover-deploy"], r["verify-recovery"]), ("cancelled", "skipped"))
        self.assertEqual(r["recovery-alert"], "success")
        self.assertIn("cancelada", RA.decide("failure", "success", "cancelled", "skipped", "0")[1])

    def test_cancelado_antes_da_verificacao_da_recuperacao(self):
        r = rodar({"verify": "failure"}, cancelar_antes_de=("verify-recovery",))
        self.assertEqual(r["verify-recovery"], "skipped")
        self.assertEqual(r["recovery-alert"], "success")


class Concorrencia(unittest.TestCase):
    def test_grupo_unico_sem_cancelar_em_andamento(self):
        import yaml
        wf = yaml.safe_load(open(WF, encoding="utf-8"))
        self.assertEqual(wf["concurrency"], {"group": "pipeline-publicacao", "cancel-in-progress": False})
        self.assertNotIn("concurrency", wf["jobs"]["recover-deploy"])   # sem grupo próprio que o tire da exclusão

    def test_guarda_publica(self):
        F, A = "20261229T151641Z-52550275163-1", "20261229T144650Z-52544708573-1"
        nova = "20261229T154650Z-52556000000-1"
        self.assertEqual(RG.decidir_publico({"generation_id": F}, F, A, A)[0], RG.OK)
        self.assertEqual(RG.decidir_publico({"generation_id": A}, F, A, A)[0], RG.NADA)
        self.assertEqual(RG.decidir_publico({"generation_id": nova}, F, A, A)[0], RG.ABORTA_PUBLICO)      # outra publicação
        self.assertEqual(RG.decidir_publico({"generation_id": F, "last_verified_publication": {"generation_id": nova}},
                                            F, A, A)[0], RG.ABORTA_MAIS_RECENTE)
        self.assertEqual(RG.decidir_publico({"generation_id": F}, F, A, nova)[0], RG.ABORTA_MAIS_RECENTE)  # estado mais novo
        self.assertEqual(RG.decidir_publico(None, F, A, A)[0], RG.ABORTA_INDISPONIVEL)                    # conservador
        self.assertEqual(RG.decidir_publico({"generation_id": F}, "x", A, A)[0], RG.ABORTA_PUBLICO)

    def test_estado_obrigatorio_ausente_ilegivel_incompativel_ou_inconsistente(self):
        """Achado da revisão: sem estado válido da última publicação verificada, NÃO republica."""
        F, A = "20261229T151641Z-52550275163-1", "20261229T144650Z-52544708573-1"
        antiga = "20261229T131641Z-52540000000-1"
        st = {"generation_id": F}
        for estado in (None, "", "lixo", 123, {"generation_id": A}):
            with self.subTest(estado=estado):
                self.assertEqual(RG.decidir_publico(st, F, A, estado)[0], RG.ABORTA_ESTADO)
        self.assertEqual(RG.decidir_publico(st, F, A, antiga)[0], RG.ABORTA_ESTADO)        # inconsistente com o alvo

    def test_ler_publicado(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        A = "20261229T144650Z-52544708573-1"
        p = os.path.join(d, "published.json")
        self.assertIsNone(RG.ler_publicado(d))                                       # ausente
        for conteudo in ("{", "[]", '{"generation_id": 5}', '{"generation_id": "x"}', '{"outro": 1}'):
            with self.subTest(conteudo=conteudo):
                open(p, "w").write(conteudo)
                self.assertIsNone(RG.ler_publicado(d))                               # ilegível/incompatível
        open(p, "w").write(json.dumps({"generation_id": A}))
        self.assertEqual(RG.ler_publicado(d), A)

    def test_cli_publico_sem_estado_aborta_e_alerta(self):
        """Ponta a ponta pelo CLI: estado ausente → código ≠ 0/3, acao=abortar; o job cai e o alerta é crítico."""
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        out = os.path.join(d, "out")
        F, A = "20261229T151641Z-52550275163-1", "20261229T144650Z-52544708573-1"
        import unittest.mock as um
        with um.patch.object(RG, "ler_status", return_value={"generation_id": F}), \
             um.patch.dict(os.environ, {"GITHUB_OUTPUT": out}):
            rc = RG.main(["publico", "--url", "https://example.org/", "--falhou", F, "--alvo", A, "--state", d])
        self.assertEqual(rc, RG.ABORTA_ESTADO)
        self.assertIn("acao=abortar", open(out).read())
        import recovery_alert as RA
        critico, _ = RA.decide("failure", "success", "failure", "skipped")       # guarda abortou → recover-deploy falha
        self.assertTrue(critico)

    def test_status_indisponivel_apos_tentativas(self):
        def op(req, t):
            raise urllib.error.URLError("x")
        self.assertIsNone(RG.ler_status("https://example.org/", opener=op, sleep=lambda s: None))

    def test_deploy_da_recuperacao_so_com_guarda(self):
        import yaml
        rd = yaml.safe_load(open(WF, encoding="utf-8"))["jobs"]["recover-deploy"]
        nomes = [s.get("name", s.get("id", s.get("uses", ""))) for s in rd["steps"]]
        i_guarda = next(i for i, s in enumerate(rd["steps"]) if s.get("id") == "guarda")
        i_deploy = next(i for i, s in enumerate(rd["steps"]) if s.get("id") == "d")
        self.assertLess(i_guarda, i_deploy, nomes)
        self.assertEqual(rd["steps"][i_deploy]["if"], "steps.guarda.outputs.acao == 'republicar'")


# ─────────────────────────── verificação pós-deploy (C3) ───────────────────────────
class _Resp:
    def __init__(self, body):
        self.b = body

    def read(self):
        return self.b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _pacote(d, gen, arquivos):
    import hashlib
    os.makedirs(d, exist_ok=True)
    man = {"generation_id": gen, "files": {k: {"sha256": hashlib.sha256(v).hexdigest()} for k, v in arquivos.items()}}
    json.dump(man, open(os.path.join(d, "manifest.json"), "w"))
    return man


class VerificacaoPosDeploy(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.gen = "20261229T151641Z-1-1"
        self.files = {"a.json": b"{}", "assets/brand/favicon-32.png": b"PNG"}
        self.man = _pacote(self.d, self.gen, self.files)
        self.relogio = [0.0]

    def opener(self, falhas):
        """falhas: {arquivo: [exceção|None, ...]} consumidas em ordem a cada leitura."""
        st = json.dumps({"generation_id": self.gen}).encode()
        man = json.dumps(self.man).encode()

        def op(req, t):
            url = req.full_url.split("?")[0]
            rel = url.split("example.org/")[1]
            seq = falhas.get(rel) or []
            if seq:
                e = seq.pop(0)
                if e is not None:
                    raise e
            return _Resp(st if rel == "status.json" else man if rel == "manifest.json" else self.files[rel])
        return op

    def http(self, code):
        return urllib.error.HTTPError("https://example.org/x", code, "x", {}, None)

    def verificar(self, falhas, attempts=2):
        return VD.verify("https://example.org/", self.gen, self.d, opener=self.opener(falhas), attempts=attempts,
                         wait=0, sleep=lambda s: self.relogio.__setitem__(0, self.relogio[0] + s),
                         relogio=lambda: self.relogio[0])

    def test_erro_transitorio_recuperavel(self):
        r = self.verificar({"assets/brand/favicon-32.png": [self.http(503)]})
        self.assertTrue(r["ok"])
        ev = r["eventos_transitorios"]
        self.assertEqual(ev[0]["arquivo"], "assets/brand/favicon-32.png")
        self.assertEqual((ev[0]["http"], ev[0]["tentativa"], ev[0]["recuperavel"]), (503, 1, True))
        self.assertIn("duracao_ms", ev[0])
        self.assertNotIn("?", json.dumps(ev))                     # arquivo sanitizado, sem parâmetros

    def test_404_de_propagacao_dentro_do_limite(self):
        self.assertTrue(self.verificar({"assets/brand/favicon-32.png": [self.http(404), self.http(404)]})["ok"])

    def test_tentativas_limitadas(self):
        r = self.verificar({"assets/brand/favicon-32.png": [self.http(503)] * 5})
        self.assertFalse(r["ok"])
        self.assertIn("HTTPError 503", r["reason"])
        self.assertEqual(len([e for e in r["eventos_transitorios"] if e["arquivo"].endswith("png")]), VD.TENTATIVAS_ARQUIVO)

    def test_http_nao_recuperavel_e_fatal(self):
        r = self.verificar({"a.json": [self.http(403)]})
        self.assertFalse(r["ok"])
        self.assertEqual(len(r["eventos_transitorios"]), 1)

    def test_divergencia_de_conteudo_e_fatal(self):
        self.files["a.json"] = b'{"x":1}'                          # servido ≠ manifesto local
        r = self.verificar({})
        self.assertFalse(r["ok"])
        self.assertIn("SHA-256 publicado diverge", r["reason"])
        self.assertNotIn("eventos_transitorios", r)

    def test_prazo_global_efetivo(self):
        """Nenhuma requisição começa nem é configurada além do prazo; o timeout respeita o orçamento restante."""
        inicios, timeouts = [], []
        relogio = [0.0]

        def op(req, t):
            inicios.append(relogio[0]); timeouts.append(t)
            relogio[0] += t                                    # cada requisição consome o timeout inteiro
            raise urllib.error.URLError("timeout")
        r = VD.verify("https://example.org/", self.gen, self.d, opener=op, attempts=100, wait=30,
                      sleep=lambda s: relogio.__setitem__(0, relogio[0] + s), relogio=lambda: relogio[0])
        self.assertFalse(r["ok"])
        self.assertTrue(r.get("prazo_esgotado"))
        for ini, t in zip(inicios, timeouts):
            self.assertLess(ini, VD.PRAZO_TOTAL_S)
            self.assertLessEqual(ini + t, VD.PRAZO_TOTAL_S + 1e-9)
        self.assertLessEqual(relogio[0], VD.PRAZO_TOTAL_S)

    def test_prazo_com_geracao_ainda_nao_propagada(self):
        r = VD.verify("https://example.org/", "outra", self.d, opener=self.opener({}), attempts=100, wait=30,
                      sleep=lambda s: self.relogio.__setitem__(0, self.relogio[0] + s), relogio=lambda: self.relogio[0])
        self.assertFalse(r["ok"])
        self.assertTrue(r.get("prazo_esgotado"))
        self.assertIn("pode ser atraso de CDN", r["reason"])
        self.assertLessEqual(self.relogio[0], VD.PRAZO_TOTAL_S)

    def test_status_com_erro_recuperavel(self):
        r = self.verificar({"status.json": [self.http(503)]})
        self.assertTrue(r["ok"])
        self.assertEqual(r["eventos_transitorios"][0]["arquivo"], "status.json")

    def test_manifesto_com_erro_recuperavel(self):
        self.assertTrue(self.verificar({"manifest.json": [urllib.error.URLError("x")]})["ok"])

    def test_status_com_erro_nao_recuperavel_e_fatal(self):
        r = self.verificar({"status.json": [self.http(403)]}, attempts=5)
        self.assertFalse(r["ok"])
        self.assertIn("HTTP 403", r["reason"])
        self.assertEqual(len(r["eventos_transitorios"]), 1)       # sem nova rodada

    def test_arquivo_volta_dentro_da_janela_sem_recuperacao(self):
        """Cenário da revisão: arquivo temporariamente indisponível que volta dentro da janela de repetição."""
        r = self.verificar({"assets/brand/favicon-32.png": [self.http(404), urllib.error.URLError("x")]})
        self.assertTrue(r["ok"])
        self.assertEqual(len(r["eventos_transitorios"]), 2)


# ─────────────────────────── integridade do artefato ───────────────────────────
class Artefato(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.state = os.path.join(self.d, "state")
        cfg = R.load_cfg()
        docs = os.path.join(ROOT, "docs")
        self.m1 = R.generate(cfg, docs, self.state, os.path.join(self.d, "o1"), None, now=NOW - timedelta(minutes=40),
                             fetcher=Fetcher(opener=FakeNet(), sleep=lambda s: None), run_id="1")
        StateStore(self.state, NOW - timedelta(minutes=39), public_check=pp.assert_public_safe).mark_published(
            self.m1["generation_id"], "http://x/")
        self.m2 = R.generate(cfg, docs, self.state, os.path.join(self.d, "o2"), None, now=NOW - timedelta(minutes=10),
                             fetcher=Fetcher(opener=FakeNet(), sleep=lambda s: None), run_id="2")
        self.rb = os.path.join(self.d, "rb")
        self.assertEqual(R.main(["--state", self.state, "--out", self.rb, "--rollback-published"]), 0)

    def test_artefato_integro(self):
        code, msg = RG.checar_artefato(self.rb, self.state)
        self.assertEqual(code, RG.OK, msg)

    def test_artefato_ausente(self):
        self.assertEqual(RG.checar_artefato(os.path.join(self.d, "nao-existe"), self.state)[0], RG.ABORTA_ARTEFATO)
        os.remove(os.path.join(self.rb, "data.json"))
        self.assertEqual(RG.checar_artefato(self.rb, self.state)[0], RG.ABORTA_ARTEFATO)

    def test_artefato_corrompido(self):
        p = os.path.join(self.rb, "app.js")
        open(p, "a").write("\n// alterado")
        code, msg = RG.checar_artefato(self.rb, self.state)
        self.assertEqual(code, RG.ABORTA_ARTEFATO)
        self.assertIn("integridade", msg)

    def test_artefato_de_geracao_errada(self):
        code, msg = RG.checar_artefato(os.path.join(self.d, "o2"), self.state)   # pacote da geração NÃO verificada
        self.assertEqual(code, RG.ABORTA_ARTEFATO)
        self.assertIn("geração diferente", msg)

    def test_artefato_incompativel(self):
        p = os.path.join(self.state, "snapshots", self.m1["generation_id"] + ".json")
        snap = json.load(open(p))
        from pipeline.state import sha256_json
        snap["public"]["public_policy"]["version"] = "antiga"
        snap["public_sha256"] = sha256_json(snap["public"])
        json.dump(snap, open(p, "w"))
        code, _ = RG.checar_artefato(self.rb, self.state)
        self.assertEqual(code, RG.ABORTA_ARTEFATO)           # data.json ≠ snapshot (proveniência) ou política antiga

    def test_proveniencia_snapshot_adulterado(self):
        p = os.path.join(self.state, "snapshots", self.m1["generation_id"] + ".json")
        snap = json.load(open(p)); snap["public"]["vulns"] = []
        json.dump(snap, open(p, "w"))
        self.assertEqual(RG.checar_artefato(self.rb, self.state)[0], RG.ABORTA_ARTEFATO)

    def test_sem_publicacao_verificada(self):
        os.remove(os.path.join(self.state, "published.json"))
        self.assertEqual(RG.checar_artefato(self.rb, self.state)[0], RG.ABORTA_ARTEFATO)


    # ── vínculo artefato publicado = artefato validado ──
    def _tar(self):
        import tarfile
        t = os.path.join(self.d, "artifact.tar")
        with tarfile.open(t, "w") as tf:
            for nome in sorted(os.listdir(self.rb)):
                tf.add(os.path.join(self.rb, nome), arcname="./" + nome)
        return t, hashlib.sha256(open(t, "rb").read()).hexdigest()

    def test_tar_identico_ao_validado(self):
        t, sha = self._tar()
        code, msg = RG.checar_tar(t, sha, os.path.join(self.d, "x"), self.state)
        self.assertEqual(code, RG.OK, msg)

    def test_tar_substituido(self):
        """Teste negativo: artefato armazenado trocado por outro pacote íntegro (outra geração)."""
        t, sha = self._tar()
        import tarfile
        with tarfile.open(t, "w") as tf:
            o2 = os.path.join(self.d, "o2")
            for nome in sorted(os.listdir(o2)):
                tf.add(os.path.join(o2, nome), arcname="./" + nome)
        code, msg = RG.checar_tar(t, sha, os.path.join(self.d, "x"), self.state)
        self.assertEqual(code, RG.ABORTA_ARTEFATO)
        self.assertIn("difere do validado", msg)

    def test_tar_corrompido(self):
        t, sha = self._tar()
        b = bytearray(open(t, "rb").read()); b[len(b) // 2] ^= 0xFF
        open(t, "wb").write(bytes(b))
        self.assertEqual(RG.checar_tar(t, sha, os.path.join(self.d, "x"), self.state)[0], RG.ABORTA_ARTEFATO)

    def test_tar_ausente_ou_sem_identidade(self):
        t, sha = self._tar()
        self.assertEqual(RG.checar_tar(t + ".nao", sha, os.path.join(self.d, "x"), self.state)[0], RG.ABORTA_ARTEFATO)
        for ruim in ("", "abc", None, sha.upper()):
            with self.subTest(sha=ruim):
                self.assertEqual(RG.checar_tar(t, ruim, os.path.join(self.d, "x"), self.state)[0], RG.ABORTA_ARTEFATO)

    def test_tar_com_membro_inseguro(self):
        import tarfile, io
        t = os.path.join(self.d, "mal.tar")
        with tarfile.open(t, "w") as tf:
            info = tarfile.TarInfo("../fora.txt"); dados = b"x"; info.size = 1
            tf.addfile(info, io.BytesIO(dados))
        sha = hashlib.sha256(open(t, "rb").read()).hexdigest()
        code, _ = RG.checar_tar(t, sha, os.path.join(self.d, "x"), self.state)
        self.assertEqual(code, RG.ABORTA_ARTEFATO)
        self.assertFalse(os.path.exists(os.path.join(self.d, "fora.txt")))

    def test_workflow_vincula_identidade(self):
        import yaml
        jobs = yaml.safe_load(open(WF, encoding="utf-8"))["jobs"]
        self.assertIn("artifact_sha", jobs["recover-build"]["outputs"])
        passos = jobs["recover-deploy"]["steps"]
        i_conf = next(i for i, s in enumerate(passos) if "artefato-tar" in str(s.get("run", "")))
        i_dep = next(i for i, s in enumerate(passos) if s.get("id") == "d")
        self.assertLess(i_conf, i_dep)
        self.assertIn("needs.recover-build.outputs.artifact_sha", str(passos[i_conf]))


class Coerencia(unittest.TestCase):
    def test_formato_de_geracao_igual_ao_do_estado(self):
        from pipeline.state import GEN_RE
        self.assertEqual(RG.GEN.pattern, GEN_RE.pattern)


class PrevencaoDeCiclos(unittest.TestCase):
    def test_nenhum_job_de_recuperacao_depende_de_si_mesmo_ou_reage_a_falha_propria(self):
        jobs = G.carregar(WF)
        for j in CADEIA:
            self.assertNotIn("failure()", jobs[j]["if"], j)
        self.assertNotIn("verify-recovery", jobs["recover-build"]["needs"])
        self.assertNotIn("recovery-alert", sum((d["needs"] for d in jobs.values()), []))

    def test_trava_de_recuperacoes_por_janela_preservada(self):
        from pipeline.recover import MAX_RECOVERIES
        self.assertGreaterEqual(MAX_RECOVERIES, 1)
        self.assertIn("--rollback-published", open(WF, encoding="utf-8").read())


class AlertaExterno(unittest.TestCase):
    def test_check_distinto_e_opcional(self):
        import yaml
        ra = yaml.safe_load(open(WF, encoding="utf-8"))["jobs"]["recovery-alert"]
        passo = next(s for s in ra["steps"] if "check distinto" in s.get("name", ""))
        self.assertEqual(passo["env"], {"HC_URL": "${{ secrets.RECOVERY_PING_URL }}"})
        self.assertTrue(passo.get("continue-on-error"))
        self.assertIn("--fail", passo["run"])

    def test_sinal_gravado(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        s = os.path.join(d, "sinal.txt")
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()):
            RA.main(["--verify", "failure", "--recover-build", "success", "--recover-deploy", "failure", "--saida-sinal", s])
        self.assertEqual(open(s).read(), "critico")
        with contextlib.redirect_stdout(io.StringIO()):
            RA.main(["--verify", "failure", "--recover-build", "success", "--recover-deploy", "success",
                     "--verify-recovery", "success", "--saida-sinal", s])
        self.assertEqual(open(s).read(), "ok")


if __name__ == "__main__":
    unittest.main()
