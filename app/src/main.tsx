import React from "react";
import { createRoot } from "react-dom/client";
import "./styles/index.css";
import { App } from "./App";
import { createApi } from "./api";

createApi().then((api) => {
  createRoot(document.getElementById("root")!).render(
    <React.StrictMode><App api={api} /></React.StrictMode>,
  );
});
