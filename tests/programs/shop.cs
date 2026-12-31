using System;
using System.Drawing;
using System.Windows.Forms;
using System.Text;

static class Program {
    [STAThread]
    static void Main() {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new Shop());
        Console.WriteLine("closed");
    }
}
class Shop : Form {
    TextBox name = new TextBox { Location = new Point(100, 10), Width = 150, Name = "name" };
    TextBox count = new TextBox { Location = new Point(100, 40), Width = 50, Name = "count" };
    ComboBox kind = new ComboBox { Location = new Point(100, 70), DropDownStyle = ComboBoxStyle.DropDownList };
    CheckBox gift = new CheckBox { Location = new Point(10, 100), Text = "&Gift" };
    ListBox list = new ListBox { Location = new Point(10, 130), Size = new Size(250, 80) };
    Button add = new Button { Location = new Point(10, 220), Text = "&Add" };
    Label sum = new Label { Location = new Point(100, 225), Text = "0", AutoSize = true };
    decimal total;
    public Shop() {
        Text = "Shop";
        ClientSize = new Size(280, 260);
        kind.Items.AddRange(new object[] { "apple", "pear", "plum" });
        kind.SelectedIndex = 0;
        add.Click += Add;
        AcceptButton = add;
        var m = new MenuStrip();
        var f = new ToolStripMenuItem("&File");
        f.DropDownItems.Add("&About", null, (s, e) => MessageBox.Show(this, "Shop 1.0", "About"));
        f.DropDownItems.Add("E&xit", null, (s, e) => Close());
        m.Items.Add(f);
        Controls.AddRange(new Control[] { new Label { Text = "Name", Location = new Point(10, 13), AutoSize = true }, name, count, kind, gift, list, add, sum, m });
        FormClosing += (s, e) => Console.WriteLine("closing " + e.CloseReason);
    }
    void Add(object s, EventArgs e) {
        int n;
        if (!int.TryParse(count.Text, out n) || n < 1) { MessageBox.Show(this, "How many?", "Shop", MessageBoxButtons.OK, MessageBoxIcon.Warning); count.Focus(); return; }
        decimal price = new[] { 0.5m, 0.75m, 0.2m }[kind.SelectedIndex] * n + (gift.Checked ? 2 : 0);
        total += price;
        list.Items.Add(string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0} x {1} for {2}: {3:0.00}", n, kind.Text, name.Text, price));
        sum.Text = total.ToString("0.00", System.Globalization.CultureInfo.InvariantCulture);
    }
}
