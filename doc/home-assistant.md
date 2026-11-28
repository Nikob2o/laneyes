# Présence Laneyes dans Home Assistant

Laneyes expose la présence des appareils **surveillés** ou **nommés à la main** :

- `GET /api/presence` : la liste (`nom`, `mac`, `ip`, `en_ligne`, `vu_le`, `surveille`) ;
- `GET /api/presence/<mac>` : un appareil (MAC en majuscules ou minuscules, `:` ou `-`).

L'état suit le dernier scan rapide (toutes les 10 à 15 min selon `AUTO_SCAN_MINUTES`) : c'est
une présence « à la maison depuis un quart d'heure », pas à la seconde.

## Adresse à utiliser depuis Home Assistant

Laneyes tourne en réseau hôte sur rpi4-worker : son API répond sur `http://192.168.42.50:5000`
depuis le LAN, sans passer par l'ingress (et donc sans son authentification). Home Assistant,
en réseau hôte sur rpi4-worker2, l'atteint directement.

## Bloc à coller dans `configuration.yaml`

Un capteur binaire par appareil ; remplacer la MAC et le nom.

```yaml
binary_sensor:
  - platform: rest
    name: "Téléphone de Léa à la maison"
    resource: http://192.168.42.50:5000/api/presence/AA:BB:CC:DD:EE:FF
    method: GET
    scan_interval: 60
    timeout: 10
    device_class: presence
    value_template: "{{ value_json.en_ligne }}"
    json_attributes:
      - ip
      - vu_le
      - surveille
```

Pour plusieurs appareils d'un coup, avec un seul appel :

```yaml
rest:
  - resource: http://192.168.42.50:5000/api/presence
    scan_interval: 60
    timeout: 10
    binary_sensor:
      - name: "Téléphone de Léa à la maison"
        device_class: presence
        value_template: >-
          {{ (value_json | selectattr('mac', 'eq', 'AA:BB:CC:DD:EE:FF') | map(attribute='en_ligne') | first) | default(false) }}
      - name: "NAS en ligne"
        device_class: connectivity
        value_template: >-
          {{ (value_json | selectattr('mac', 'eq', '11:22:33:44:55:66') | map(attribute='en_ligne') | first) | default(false) }}
```

Un appareil inconnu de Laneyes répond `404` : le capteur passe alors « indisponible ».
