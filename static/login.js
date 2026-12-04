const capability = location.hash.slice(1);
history.replaceState(null, "", "/");
if (capability) {
  fetch("/authenticate", {
    method: "POST",
    headers: {"Content-Type": "application/x-www-form-urlencoded"},
    body: new URLSearchParams({capability})
  }).then(response => {
    if (response.ok) location.reload();
    else document.getElementById("message").textContent = "Local access was denied. Restart the GUI and use its private URL.";
  }).catch(() => {
    document.getElementById("message").textContent = "Could not connect to the local service.";
  });
} else {
  document.getElementById("message").textContent = "A private launch URL is required.";
}
