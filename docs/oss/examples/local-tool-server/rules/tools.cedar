// Agents may see and use the tools of the notes server.
permit(
  principal,
  action in [SwaYantra::Action::"tool.list", SwaYantra::Action::"tool.call"],
  resource
) when { resource.server == "notes" };

// Nobody deletes anything, whatever the tool is called. A forbid always wins over a permit.
forbid(
  principal,
  action == SwaYantra::Action::"tool.call",
  resource
) when { resource.name like "delete_*" };
