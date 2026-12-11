const capability = location.hash.slice(1) || sessionStorage.getItem("jsm-capability");
history.replaceState(null, "", "/");
if (capability) {
  sessionStorage.setItem("jsm-capability", capability);
  const headers = {"X-JSM-Capability": capability};
  const authenticate = () => fetch("/authenticate", {
    method: "POST",
    headers: {...headers, "Content-Type": "application/x-www-form-urlencoded"},
    body: new URLSearchParams({capability})
  });
  const load = () => fetch("/app", {headers});
  load().then(response => response.status === 403 ? authenticate().then(load) : response)
    .then(response => {
    if (!response.ok) {
      sessionStorage.removeItem("jsm-capability");
      document.getElementById("message").textContent = "Local access was denied. Restart the GUI and use its private URL.";
      return;
    }
    return response.text().then(html => {
      document.open();
      document.write(html);
      document.close();
    });
  }).catch(() => {
    document.getElementById("message").textContent = "Could not connect to the local service.";
  });
} else {
  document.getElementById("message").textContent = "A private launch URL is required.";
}
