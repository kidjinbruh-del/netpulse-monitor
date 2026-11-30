"use strict";

const Topology = {
  kinds: {master:"NetPulse", router:"Маршрутизатор", switch:"Коммутатор",
    server:"Сервер", infra:"Инфраструктура", pc:"Компьютер", host:"Устройство"},
  states: {online:"В сети", warning:"Есть проблемы", offline:"Нет связи", unknown:"Не проверено"},

  init() {
    $("topology-refresh").onclick = () => this.load();
    $("topology-search").oninput = () => this.render();
    for (const id of ["topology-type","topology-status"]) $(id).onchange = () => this.render();
    $("topology-rows").onclick = event => {
      const button = event.target.closest("button[data-node]");
      if (button) this.select(button.dataset.node, true);
    };
    $("topology-detail").onclick = event => {
      const related = event.target.closest("button[data-related]");
      if (related) {
        for (const id of ["topology-search","topology-type","topology-status"]) $(id).value = "";
        this.selected = related.dataset.related;
        this.render();
        const button = Array.from($("topology-rows").querySelectorAll("button[data-node]"))
          .find(row => row.dataset.node === this.selected);
        button?.focus();
      }
      if (event.target.id === "topology-diagnose" && this.nodes.get(this.selected)?.ip) {
        const address = this.nodes.get(this.selected).ip;
        for (const id of ["ping-target","mtr-target","trace-target"]) $(id).value = address;
        UI.switchView("diag");
        $("ping-target").focus();
      }
    };
    document.querySelectorAll("[data-topology-export]").forEach(button => {
      button.onclick = () => {
        button.closest("details").open = false;
        this.export(button.dataset.topologyExport);
      };
    });
  },

  label(node) {
    return node.alias || (node.hostname !== "-" && node.hostname) ||
      node.sys_name || node.name || node.ip || "Устройство без имени";
  },

  status(node) {
    if (node.online === false) return "offline";
    if (node.online !== true) return "unknown";
    return node.karma != null && node.karma < 80 ? "warning" : "online";
  },

  relation(link) {
    return link.kind === "default_route" ? "Маршрут по умолчанию" :
      ("Таблица MAC" + (link.port ? " · " + link.port : ""));
  },

  async load() {
    const refresh = $("topology-refresh");
    if (refresh.disabled) return;
    refresh.disabled = true;
    $("topology-meta").textContent = "Обновляем данные…";
    try {
      const data = await apiGet("map");
      this.gateway = data.gateway;
      this.nodes = new Map((data.nodes || []).map((node,index) => [
        node.id || node.ip || "node-" + index, { ...node }
      ]));
      const observer = Array.from(this.nodes).find(([,node]) => node.kind === "master");
      const fallback = observer && this.nodes.has(data.gateway) && observer[0] !== data.gateway
        ? [{source:observer[0],target:data.gateway,kind:"default_route"}] : [];
      if (!data.links && this.nodes.has(data.gateway)) this.nodes.get(data.gateway).online = null;
      this.links = (data.links || fallback).filter(link =>
        this.nodes.has(link.source) && this.nodes.has(link.target));
      this.byNode = new Map(Array.from(this.nodes.keys(), key => [key, []]));
      for (const link of this.links) {
        this.byNode.get(link.source).push(link);
        this.byNode.get(link.target).push(link);
      }
      this.failed = false;
      this.render();
    } catch (error) {
      this.failed = true;
      if (this.nodes) this.render();
      else {
        $("topology-meta").textContent = "Не удалось загрузить топологию. Повторите обновление.";
        $("topology-detail").textContent = "";
      }
      if (error instanceof UnauthorizedError) UI.showLogin();
    } finally {
      refresh.disabled = false;
    }
  },

  render() {
    if (!this.nodes) return;
    const search = $("topology-search").value.trim().toLocaleLowerCase("ru");
    const wantedState = $("topology-status").value;
    const wantedType = $("topology-type").value;
    this.visible = Array.from(this.nodes).filter(([key,node]) => {
      const kind = node.kind in this.kinds && node.kind !== "infra" ? node.kind : "host";
      const fields = [this.label(node),node.ip,node.mac,node.name,node.vendor,
        ...this.byNode.get(key).map(link => link.port)];
      return (!wantedState || this.status(node) === wantedState) &&
        (!wantedType || wantedType === kind) &&
        (!search || fields.some(value => String(value || "").toLocaleLowerCase("ru").includes(search)));
    });
    if (!this.visible.some(([key]) => key === this.selected)) this.selected = this.visible[0]?.[0];
    $("topology-meta").textContent = (this.failed ? "Обновление не удалось · показаны последние данные · " : "") +
      "Показано " + this.visible.length + " из " + this.nodes.size + " · Шлюз " + (this.gateway || "не определён");
    const empty = $("topology-empty");
    empty.hidden = this.visible.length !== 0;
    empty.textContent = this.nodes.size ? "По этим фильтрам устройств нет." : "Данных об устройствах пока нет.";
    $("topology-rows").innerHTML = this.visible.map(([key,node]) => {
      const status = this.status(node);
      const connections = this.byNode.get(key);
      return '<tr><td><button type="button" data-node="' + esc(key) + '" aria-pressed="false">' +
        '<strong>' + esc(this.label(node)) + '</strong><span>' + esc(node.ip || "IP не определён") +
        ' · ' + esc(this.kinds[node.kind] || "Устройство") + '</span></button></td>' +
        '<td><span class="topology-state" data-status="' + status + '">' + this.states[status] + '</span></td>' +
        '<td>' + (connections.length ? connections.length : '—') + '</td></tr>';
    }).join("");
    this.select(this.selected);
  },

  select(key, scroll = false) {
    this.selected = key;
    const node = this.nodes.get(key);
    const detail = $("topology-detail");
    $("topology-rows").querySelectorAll("button[data-node]").forEach(button => {
      const active = button.dataset.node === key;
      button.setAttribute("aria-pressed", String(active));
      button.closest("tr").classList.toggle("selected", active);
    });
    if (!node) {
      detail.innerHTML = '<p class="muted">Выберите устройство из списка.</p>';
      return;
    }
    const facts = [["IP",node.ip],["MAC",node.mac],["Производитель",node.vendor],
      ["Имя SNMP",node.sys_name],["Последнее наблюдение",this.date(node.last_seen)]]
      .filter(([,value]) => value);
    const links = this.byNode.get(key);
    detail.innerHTML = '<header><h3>' + esc(this.label(node)) + '</h3><span class="topology-state" data-status="' +
      this.status(node) + '">' + this.states[this.status(node)] + '</span></header>' +
      '<dl>' + facts.map(([label,value]) => '<dt>' + label + '</dt><dd>' + esc(value) + '</dd>').join("") + '</dl>' +
      '<h4>Связи и наблюдения</h4>' + (links.length ? '<ul class="topology-links">' + links.map(link => {
        const other = link.source === key ? link.target : link.source;
        return '<li><span>' + esc(this.relation(link)) + '</span><button type="button" data-related="' +
          esc(other) + '">' + esc(this.label(this.nodes.get(other))) + '</button>' +
          (link.observed_at ? '<small>' + esc(this.date(link.observed_at)) + '</small>' : '') + '</li>';
      }).join("") + '</ul>' : '<p class="muted">Связи для устройства не обнаружены.</p>') +
      (links.some(link => link.kind === "bridge_fdb") ?
        '<p class="muted topology-note">Таблица MAC показывает, где коммутатор видел устройство. Прямое подключение не подтверждено.</p>' : '') +
      (links.some(link => link.kind === "default_route") ?
        '<p class="muted topology-note">Маршрут взят из настроек этой машины.</p>' : '') +
      (node.ip ? '<button id="topology-diagnose" type="button" class="btn accent">Открыть диагностику</button>' : '');
    if (scroll && matchMedia("(max-width: 740px)").matches) detail.scrollIntoView({block:"nearest"});
  },

  date(value) {
    if (!value) return "";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "" : date.toLocaleString("ru-RU");
  },

  export(format) {
    const visible = this.visible || [];
    if (!visible.length) return toast("Нет устройств для экспорта", true);
    const selected = new Set(visible.map(([key]) => key));
    const base = "netpulse-topology-" + new Date().toISOString().slice(0,10);
    if (format === "json") {
      const data = visible.map(([id,node]) => ({ ...node, id }));
      const links = this.links.filter(link => selected.has(link.source) && selected.has(link.target));
      UI._download(new Blob([JSON.stringify({gateway:this.gateway,nodes:data,links},null,2)],
        {type:"application/json"}), base + ".json");
      return;
    }
    if (format === "print") {
      window.print();
      return;
    }
    const width = 960, height = 84 + visible.length * 43;
    const lines = visible.map(([id,node],i) => {
      const y = 68 + i * 43;
      const short = value => String(value || "").slice(0, 43);
      const connections = this.byNode.get(id);
      return '<text x="24" y="' + y + '">' + esc(short(this.label(node))) +
        '</text><text x="380" y="' + y + '">' + esc(node.ip || "—") +
        '</text><text x="540" y="' + y + '">' + this.states[this.status(node)] +
        '</text><text x="720" y="' + y + '">' + esc(short(connections[0] && this.relation(connections[0]) || "—")) +
        '</text><path d="M24 ' + (y+13) + 'H936" stroke="#d2d9d2"/>';
    }).join("");
    const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="' + width + '" height="' + height +
      '"><rect width="100%" height="100%" fill="#fff"/><g fill="#15201a" font-family="system-ui" font-size="14">' +
      '<text x="24" y="32" font-size="21" font-weight="700">Топология сети · ' + visible.length + '</text>' +
      lines + '</g></svg>';
    if (format === "svg") {
      UI._download(new Blob([svg],{type:"image/svg+xml"}),base + ".svg");
      return;
    }
    if (height > 8000) return toast("Для такого списка выберите SVG или JSON", true);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = width * 2;
      canvas.height = height * 2;
      canvas.getContext("2d").drawImage(img, 0, 0, canvas.width, canvas.height);
      canvas.toBlob(blob => blob ? UI._download(blob,base + ".png") : toast("Не удалось создать PNG",true));
    };
    img.onerror = () => toast("Не удалось создать PNG",true);
    img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);
  },
};
