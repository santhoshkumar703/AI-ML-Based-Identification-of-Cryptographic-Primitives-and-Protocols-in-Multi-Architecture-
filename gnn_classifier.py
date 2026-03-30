import torch
import torch.nn as nn

# pip install torch-geometric
from torch_geometric.nn import GCNConv


class CryptoGNN(nn.Module):
    """Graph Neural Network classifier using Control Flow Graphs."""

    def __init__(self, input_dim=18, hidden_dim=64, num_classes=4):
        super().__init__()
        self.conv1 = GCNConv(input_dim, hidden_dim)
        self.conv2 = GCNConv(hidden_dim, hidden_dim)
        self.fc    = nn.Linear(hidden_dim, num_classes)

    def forward(self, x, edge_index):
        x = self.conv1(x, edge_index)
        x = torch.relu(x)
        x = self.conv2(x, edge_index)
        x = self.fc(x)
        return x


def train_gnn(training_data, features_list, epochs=10):
    """Train the GNN model on labeled function CFGs."""
    model     = CryptoGNN()
    optimizer = torch.optim.Adam(model.parameters(), lr=0.01)
    criterion = nn.CrossEntropyLoss()

    # Label mapping
    label_map = {"AES": 0, "RSA": 1, "SHA256": 2, "UNKNOWN": 3}

    for epoch in range(epochs):
        total_loss = 0.0
        for (func, label_str), features in zip(training_data, features_list):
            label = torch.tensor([label_map.get(label_str, 3)], dtype=torch.long)

            edges = list(func.cfg.edges())
            if not edges:
                continue

            x          = torch.tensor(features, dtype=torch.float).unsqueeze(0)
            edge_index = torch.tensor(edges, dtype=torch.long).t().contiguous()

            optimizer.zero_grad()
            out  = model(x, edge_index)
            loss = criterion(out, label)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()

        print(f"Epoch {epoch+1}/{epochs} — Loss: {total_loss:.4f}")

    return model


if __name__ == "__main__":
    print("GNN Classifier ready. Call train_gnn(training_data, features_list) to train.")
