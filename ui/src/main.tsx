import { render } from "solid-js/web";
import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/layout.css";
import "./styles/components.css";
import { App } from "./App";
import { store } from "./state/store";

const root = document.getElementById("root");
if (!root) {
  throw new Error("Missing #root element");
}

void store.initApp();
render(() => <App />, root);
