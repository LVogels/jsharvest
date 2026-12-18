// Hand-written sample: HTTP client calls with visible methods.
import axios from "axios";
const BASE = "https://api.example.com";

export function loadUsers() {
  return axios.get("/api/v2/admin/users");
}
export function createOrder(order) {
  return axios.post("/api/v1/orders", order);
}
export function removeItem(id) {
  return axios.delete("/api/v1/items/" + id);
}
export function legacy() {
  var x = new XMLHttpRequest();
  x.open("PUT", "/internal/legacy/save");
  $.ajax({ url: "/api/v1/export/csv", type: "POST", data: { format: "csv" } });
  $.getJSON("/api/v1/profile/settings");
  return fetch("/api/health");
}
export function withBody() {
  return fetch("/api/v1/login", {
    method: "POST",
    body: JSON.stringify({ email: e, password: p, rememberMe: true }),
  });
}
export const search = (q) => fetch("/api/search?q=" + q + "&page=2&sort=asc");
const logo = "/static/img/logo.png";
const font = "/assets/fonts/inter.woff2";
const root = "/";
