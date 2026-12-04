document.addEventListener("htmx:configRequest", event => {
  event.detail.headers["X-JSM-Capability"] = sessionStorage.getItem("jsm-capability");
});
