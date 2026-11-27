"""Deduplicacion V2 (scripts/features/deduplicar_v2.py) en el motor.

- el Deduplicador incremental del motor da lo mismo que deduplicar_espejo_v2 sobre todo el
  horizonte (actualizar y deslizar), con copias del espejo, RST identicos, copias a mas de 5 ms,
  difusion y llegadas desordenadas: la particion clave_espejo es mas gruesa que la clave V2;
- el motor usa v1 por omision y v2 solo con --deduplicacion v2;
- el modulo es identico al del extractor V2 cuando el repositorio de la tesis esta al lado.
"""
from __future__ import annotations

import hashlib
import ipaddress
import random
import sys
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RAIZ / "scripts" / "engine"))
sys.path.insert(0, str(RAIZ / "scripts" / "features"))

import deduplicar_v2 as dv2  # noqa: E402
import extract_multilayer_v2 as v2  # noqa: E402
import motor_incremental as inc  # noqa: E402

RED = ipaddress.ip_network("10.10.0.0/16")


def ctx(t, src, dst, proto=6, sport=40000, dport=80, flags=0x18, seq=1, ack=0, pay=100, ttl=64,
        vlan=20, ipid=1, icmp_type=-1, icmp_id=0):
    p = v2.ParsedPacket(timestamp=t, src_ip=src, dst_ip=dst, ip_length=40 + pay, protocol=proto, ttl=ttl,
                        src_port=sport if proto in (6, 17) else 0, dst_port=dport if proto in (6, 17) else 0,
                        tcp_flags=flags if proto == 6 else 0, tcp_seq=seq if proto == 6 else 0,
                        tcp_payload_length=pay if proto == 6 else 0, icmp_type=icmp_type, icmp_id=icmp_id)
    return dv2.FrameContextV2(p, vlan, ipid, ack if proto == 6 else 0)


def copia(c, dt, ttl=None, vlan=None):
    p = v2.ParsedPacket(**{**c.packet.__dict__, "timestamp": c.packet.timestamp + dt,
                           "ttl": c.packet.ttl if ttl is None else ttl})
    return dv2.FrameContextV2(p, c.vlan if vlan is None else vlan, c.ip_id, c.tcp_ack)


def trafico(rnd, t0, t1, n):
    hosts = ["10.10.20.21", "10.10.20.22", "10.10.30.10", "10.10.60.11", "10.10.20.255"]
    out = []
    for _ in range(n):
        t = rnd.uniform(t0, t1)
        a, b = rnd.sample(hosts, 2)
        proto = rnd.choice([6, 6, 6, 17, 1])
        c = ctx(t, a, b, proto, rnd.choice([40000, 40001]), rnd.choice([80, 53]),
                rnd.choice([0x10, 0x18, 0x04]), rnd.choice([1, 2]), rnd.choice([0, 5, 9]),
                rnd.choice([0, 100]), 64, rnd.choice([20, 30]), rnd.choice([0, 1, 2]),
                rnd.choice([0, 8]) if proto == 1 else -1, 1 if proto == 1 else 0)
        out.append(c)
        r = rnd.random()
        if r < 0.3:      # copia entre VLAN, a veces a mas de 5 ms y a veces antes
            out.append(copia(c, rnd.choice([0.0002, -0.0003, 0.006, 0.015]), 63, 50 - c.vlan))
        elif r < 0.4:    # transmision identica (RST doble) con sus dos copias
            out += [copia(c, 0.00001), copia(c, 0.0002, 63, 50 - c.vlan), copia(c, 0.00021, 63, 50 - c.vlan)]
        elif r < 0.45:   # copia identica (difusion)
            out.append(copia(c, 0.0001))
    return out


class DeduplicadorIncrementalV2(unittest.TestCase):
    def test_actualizar_igual_a_la_global(self):
        for semilla in range(25):
            rnd = random.Random(semilla)
            d = inc.Deduplicador(dv2.deduplicar_espejo_v2)
            anillo, llegada, n = [], {}, 0
            for ciclo in range(12):
                nuevas = sorted(trafico(rnd, ciclo * 5.0, ciclo * 5.0 + 5.0, 60), key=lambda c: c.packet.timestamp)
                for c in nuevas:
                    llegada[id(c)] = n
                    n += 1
                anillo.extend(nuevas)
                corte = ciclo * 5.0 - 18.0
                anillo = [c for c in anillo if c.packet.timestamp >= corte]
                anillo.sort(key=lambda c: (c.packet.timestamp, llegada[id(c)]))
                ref, ref_q = dv2.deduplicar_espejo_v2(anillo)
                got, got_q = d.actualizar(anillo, llegada)
                msg = f"semilla {semilla} ciclo {ciclo}"
                self.assertEqual(got_q, ref_q, msg)
                self.assertEqual([id(p) for p in got], [id(p) for p in ref], msg)

    def test_deslizar_igual_a_la_global_con_atribucion(self):
        for semilla in range(30):
            rnd = random.Random(900 + semilla)
            d = inc.Deduplicador(dv2.deduplicar_espejo_v2)
            at = inc.Atribuidor(v2.attribute_packets, v2.canonical_flow_key)
            buffer, llegada, llegada_p, n, pendientes, corte = [], {}, {}, 0, [], -1e9
            for ciclo in range(14):
                nuevas = sorted(trafico(rnd, ciclo * 5.0, ciclo * 5.0 + 5.0, 50), key=lambda c: c.packet.timestamp)
                if rnd.random() < 0.3:   # fichero retrasado
                    nuevas += trafico(rnd, ciclo * 5.0 - 12.0, ciclo * 5.0 - 8.0, 10)
                for c in nuevas:
                    llegada[id(c)] = n
                    llegada_p[id(c.packet)] = n
                    n += 1
                buffer.extend(nuevas)
                pendientes.extend(nuevas)
                for _ in range(rnd.choice([1, 2])):
                    corte = max(corte, ciclo * 5.0 - 20.0 + rnd.uniform(0, 4))
                    horizonte = sorted((c for c in buffer if c.packet.timestamp >= corte),
                                       key=lambda c: (c.packet.timestamp, llegada[id(c)]))
                    ref_paq, ref_q = dv2.deduplicar_espejo_v2(horizonte)
                    paq, q, entran, salen = d.deslizar(corte, pendientes, llegada)
                    pendientes = []
                    obs = at.deslizar(paq, entran, salen, RED, lambda p: (p.timestamp, llegada_p[id(p)]))
                    msg = f"semilla {semilla} ciclo {ciclo}"
                    self.assertEqual(q, ref_q, msg)
                    self.assertEqual([id(p) for p in paq], [id(p) for p in ref_paq], msg)
                    self.assertEqual(obs, v2.attribute_packets(ref_paq, RED), msg)
                buffer = [c for c in buffer if c.packet.timestamp >= corte]

    def test_particion_del_motor_mas_gruesa_que_la_clave_v2(self):
        rnd = random.Random(7)
        cs = trafico(rnd, 0, 10, 300)
        por_v2 = {}
        for c in cs:
            por_v2.setdefault(dv2.clave_v2(c), set()).add(inc.clave_espejo(c))
        self.assertTrue(all(len(s) == 1 for s in por_v2.values()))

    def test_rst_identicos_y_copia_a_mas_de_5_ms(self):
        a = ctx(100, "10.10.20.21", "10.10.30.10", flags=0x04, ipid=0)
        cs = [a, copia(a, 0.00001), copia(a, 0.0002, 63, 30), copia(a, 0.00021, 63, 30)]
        self.assertEqual(len(dv2.deduplicar_espejo_v2(cs)[0]), 2)
        b = ctx(200, "10.10.20.21", "10.10.30.10")
        self.assertEqual(len(dv2.deduplicar_espejo_v2([b, copia(b, 0.0051, 63, 30)])[0]), 1)


class OpcionDelMotor(unittest.TestCase):
    def test_v1_por_omision_y_v2_con_la_opcion(self):
        t = (RAIZ / "scripts" / "engine" / "motor_decision.py").read_text(encoding="utf-8")
        self.assertIn('"--deduplicacion"', t)
        self.assertIn('default="v1"', t[t.index('"--deduplicacion"'):][:200])
        self.assertIn("dv2.deduplicar_espejo_v2 if dedup_v2 else v3.deduplicar_espejo", t)
        self.assertIn("parse_pcap_to_packets(pcap, parse_contexto)", t)


class MismoModuloQueElExtractorV2(unittest.TestCase):
    def test_identico_al_de_la_tesis(self):
        otro = RAIZ.parent / "cyberflow-v2" / "extraccion" / "deduplicar_v2.py"
        if not otro.exists():
            self.skipTest("sin el repositorio cyberflow-v2 al lado")
        h = lambda f: hashlib.sha256(f.read_bytes()).hexdigest()  # noqa: E731
        self.assertEqual(h(RAIZ / "scripts" / "features" / "deduplicar_v2.py"), h(otro))


if __name__ == "__main__":
    unittest.main()
