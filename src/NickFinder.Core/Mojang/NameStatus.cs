namespace NickFinder.Core.Mojang;

public enum NameStatus
{
    Unknown = 0,
    /// <summary>Confirmado como livre pelo endpoint oficial (requer login).</summary>
    Available = 1,
    /// <summary>Nenhuma conta usa o nome, mas ele pode estar bloqueado ou reservado.</summary>
    ProbablyAvailable = 2,
    Taken = 3,
    /// <summary>Nome proibido ou reservado pela Mojang.</summary>
    Blocked = 4,
    Error = 5,
}

public static class NameStatusText
{
    public static string ToDisplay(this NameStatus s) => s switch
    {
        NameStatus.Available => "Livre",
        NameStatus.ProbablyAvailable => "Provavelmente livre",
        NameStatus.Taken => "Em uso",
        NameStatus.Blocked => "Bloqueado",
        NameStatus.Error => "Erro",
        _ => "Pendente",
    };

    public static bool IsFree(this NameStatus s) => s is NameStatus.Available or NameStatus.ProbablyAvailable;
}
