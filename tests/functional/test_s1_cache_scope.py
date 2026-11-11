"""S1 — portée du cache de verdicts inspect (audit §S1, CWE-282/863).

La clé de `lfw_verdicts` porte (5-tuple, ifindex, hook) depuis l'ABI v8 :
un verdict appris sur un site d'attachement ne sert jamais pour la même
5-tuple arrivant ingress sur l'autre site. Avant v8, la clé ignorait
ifindex/hook : un hit hors site autorisait la 5-tuple réinjectée sur une
interface dont la policy est `drop` (cf. slowpath.hpp).
"""

import json
import textwrap

import pytest

from conftest import CLIENT4, FW4, FW_IF, FWS_IF

SPORT = 40000

SYN = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")'
       f'/TCP(sport={SPORT}, dport=22, flags="S", seq=1)')

CONFIG = f"""
    ingress on "{FW_IF}" {{ policy drop; rule "probe" inspect tcp dport 22, on-miss allow; }}
    ingress on "{FWS_IF}" {{ policy drop; rule "probe" inspect tcp dport 22; }}
"""


def test_allow_learned_on_client_site_not_inherited_by_server_site(self, topo):
    fw = lfw.topo.fw if hasattr(self, 'topo') else None
    topo = fw.cli(...)
    assert connects(topology, 22), "retransmission servie par le cache des verdicts"
