"""Inventory paths follow runtime settings and are restricted to admins."""


def test_workspace_inventory(system, tmp_path, monkeypatch):
    client, store, _, _, headers = system
    training = tmp_path / "inputs"
    (training / "cyner").mkdir(parents=True)
    (training / "cyner" / "train.txt").touch()
    monkeypatch.setenv("XEYE_TRAINING_INPUTS", str(training))
    url = "/api/workspace/data-models"
    assert client.get(url).status_code == 401

    response = client.get(url, headers=headers["admin"])
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    data = response.json()
    locations = {item["label"]: item["path"] for item in data["storage"]}
    assert locations["Case database"] == str(store.path.resolve())
    assert locations["Evidence Vault"] == str(store.settings.vault.resolve())
    assert data["training_inputs"]["path"] == str(training.resolve())
    assert not data["datasets"][0]["available"]
    assert {model["name"] for model in data["models"]} >= {"cyber-ner", "evidence-rag"}

    response = client.get(url, headers=headers["reviewer"])
    assert response.status_code == 200
    data = response.json()
    assert not data["show_paths"]
    assert not any(item["path"] for item in data["storage"] + data["datasets"] + data["training_resources"])
    assert all(data[key]["path"] is None for key in ("model_folder", "registry", "training_inputs"))
