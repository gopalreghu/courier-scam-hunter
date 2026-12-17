import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="session")
def psl():
    from scamhunt.urls import PublicSuffixList
    return PublicSuffixList.load(ROOT / "data" / "public_suffix_list.dat")


@pytest.fixture(scope="session")
def model():
    import pandas as pd
    from scamhunt import model as M
    d = M.labelled_domains(pd.read_csv(ROOT / "data" / "processed" / "courier_hosts.csv.gz",
                                       low_memory=False))
    return M.fit_final(d, "logistic")
