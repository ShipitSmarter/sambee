import React from "react";
import ReactDOM from "react-dom/client";
import "./i18n";
import "./index.css";
import App from "./App";
import { companionSession } from "./services/companionSession";

const root = ReactDOM.createRoot(document.getElementById("root") as HTMLElement);
void companionSession.load().then(() => {
  root.render(
    <React.StrictMode>
      <App />
    </React.StrictMode>
  );
});
