"use strict";

document.getElementById("show").addEventListener("change", (event) => {
  document.getElementById("password").type = event.target.checked ? "text" : "password";
});
