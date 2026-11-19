import { render } from "solid-js/web";

function App() {
  return (
    <main>
      <h1>pCryoxy</h1>
      <p>PC-00 baseline</p>
    </main>
  );
}

const root = document.getElementById("root");

if (!root) {
  throw new Error("Missing #root element");
}

render(() => <App />, root);
