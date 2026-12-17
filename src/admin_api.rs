use crate::peer::PeerMap;
use axum::{
    extract::Extension,
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use hbb_common::{log, ResultType};
use std::{net::SocketAddr, sync::Arc};

#[derive(Clone)]
struct AdminState {
    peers: PeerMap,
    token: Arc<str>,
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="fr">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MobileFTP — Administration</title>
<style>
body{font:16px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#18202a}
h1{margin-bottom:.25rem}p{color:#526070}form{display:flex;gap:.5rem;margin:1.5rem 0}
input,button{font:inherit;padding:.65rem;border:1px solid #aab4c0;border-radius:.4rem}
input{flex:1}button{cursor:pointer;background:#173e6b;color:#fff;border:0}
table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{text-align:left;padding:.7rem;border-bottom:1px solid #d9dee5}
.error{color:#a21d27}.muted{color:#657385}
</style>
<h1>MobileFTP — Administration</h1>
<p>État des appareils enregistrés sur le serveur de rendez-vous.</p>
<form id="login"><input id="token" type="password" autocomplete="current-password" placeholder="Jeton administrateur" required><button>Ouvrir la console</button></form>
<p id="message" class="muted" role="status"></p>
<table hidden id="devices"><thead><tr><th>Identifiant</th><th>État</th><th>Adresse IP</th><th>Système</th><th>Version</th><th>Dernier contact</th></tr></thead><tbody></tbody></table>
<script>
const form=document.querySelector('#login'), tokenField=document.querySelector('#token');
const message=document.querySelector('#message'), table=document.querySelector('#devices');
tokenField.value=sessionStorage.getItem('adminToken')||'';
form.addEventListener('submit',async event=>{event.preventDefault();sessionStorage.setItem('adminToken',tokenField.value);await loadDevices();});
async function loadDevices(){
  message.textContent='Chargement des appareils…'; message.className='muted';
  try {
    const response=await fetch('/api/v1/devices',{headers:{Authorization:`Bearer ${tokenField.value}`}});
    if(!response.ok) throw new Error(response.status===401?'Jeton refusé.':'Le serveur a répondu '+response.status+'.');
    const devices=await response.json(), body=table.querySelector('tbody'); body.replaceChildren();
    for(const device of devices){const row=document.createElement('tr'); for(const value of [device.id,device.online?'En ligne':'Hors ligne',device.address||'—',device.platform||'Non communiqué',device.version||'Non communiquée',device.last_seen_seconds==null?'—':device.last_seen_seconds+' s']){const cell=document.createElement('td');cell.textContent=value;row.append(cell);} body.append(row);}
    table.hidden=false;message.textContent=devices.length+' appareil(s) enregistré(s).';
  } catch(error){sessionStorage.removeItem('adminToken');table.hidden=true;message.textContent=error.message;message.className='error';}
}
if(tokenField.value) loadDevices();
setInterval(()=>{if(tokenField.value) loadDevices();},15000);
</script>
</html>"#;

pub async fn start(peers: PeerMap) -> ResultType<()> {
    let Some(token) = std::env::var("ADMIN_API_TOKEN")
        .ok()
        .filter(|token| token.len() >= 32)
    else {
        log::info!("MobileFTP admin console is disabled; set ADMIN_API_TOKEN (32+ characters) to enable it");
        return Ok(());
    };

    let address = std::env::var("ADMIN_API_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:21114".to_owned())
        .parse::<SocketAddr>()?;
    if !address.ip().is_loopback() {
        log::error!("MobileFTP admin console only binds to loopback; place an HTTPS reverse proxy in front of it for remote access");
        return Ok(());
    }
    let state = AdminState {
        peers,
        token: Arc::from(token),
    };
    let app = Router::new()
        .route("/", get(index))
        .route("/api/v1/devices", get(list_devices))
        .layer(Extension(state));

    log::info!("MobileFTP admin console listening on http://{address}");
    axum::Server::bind(&address)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn list_devices(Extension(state): Extension<AdminState>, headers: HeaderMap) -> Response {
    if !is_authorized(&headers, &state.token) {
        return (StatusCode::UNAUTHORIZED, "Jeton administrateur invalide.").into_response();
    }

    match state.peers.device_status().await {
        Ok(devices) => Json(devices).into_response(),
        Err(error) => {
            log::error!("Failed to load device status for admin console: {error}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Impossible de lire les appareils.",
            )
                .into_response()
        }
    }
}

fn is_authorized(headers: &HeaderMap, expected: &str) -> bool {
    let Some(value) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Some(supplied) = value.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(supplied.as_bytes(), expected.as_bytes())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or_default();
        let b = right.get(index).copied().unwrap_or_default();
        difference |= usize::from(a ^ b);
    }
    difference == 0
}
